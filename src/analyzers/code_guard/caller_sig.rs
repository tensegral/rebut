//! Core-4 Tree-sitter AST-driven `CALLER_SIGNATURE_BREAKAGE` (`error` per ROADMAP §3.2).
//!
//! Parses each caller file AT MOST ONCE into a cached AST summary (`CachedCallerAst`), resolving
//! module/relative import paths accurately per language so external collisions (`django.shortcuts.render`,
//! `std::fmt::format`, `Config::load`, `./v1/client` vs `./v2/client`, instance methods `client.send()`)
//! produce 0 false positives while catching real broken arity calls (including Rust turbofish `fn::<T>(...)`).

use super::ast_rules::{is_excluded_non_prod_file, is_line_suppressed};
use super::caller_arity::{
    ParsedSigArity, caller_lang_family, is_public_free_function, parse_fn_arity_and_sig_lines_ast,
};
use crate::foundation::fs_util::{
    read_bounded_source_file, sanitize_repo_relative_path, walk_repo_files,
};
use crate::foundation::text::{
    contains_word_ci, is_declaration_file, is_test_file_path, module_path_from_rel,
};
use crate::foundation::ts_lang::{
    detect_language_for_ext, node_text, select_ts_language, with_ts_parser,
};
use crate::foundation::types::{CodeViolation, FunctionSpan};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

const MAX_CALLER_SCAN_FILES: usize = 1_500;
const MAX_CALLER_SCAN_MS: u64 = 1_500;

#[derive(Debug, Clone)]
enum CallerImport {
    PyImport {
        mod_path: String,
        binding: String,
    },
    PyFrom {
        rel_dots: usize,
        mod_spec: String,
        orig: String,
        alias: Option<String>,
        is_wildcard: bool,
    },
    JsTs {
        spec: String,
        named_orig: Option<String>,
        alias: Option<String>,
        is_ns_or_default: bool,
    },
    RustUse {
        raw_text: String,
    },
    GoImport {
        raw_path: String,
        alias: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct CallerCallSite {
    line_no: usize,
    qualifier: Option<String>,
    fn_name: String,
    arg_count: usize,
    is_rust_scoped: bool,
}

#[derive(Debug, Default)]
pub(super) struct CachedCallerAst {
    file_is_cfg_test: bool,
    defined_short_names: HashSet<String>,
    imports: Vec<CallerImport>,
    calls: Vec<CallerCallSite>,
}

pub(super) struct CallerRepoFile {
    pub(super) rel: String,
    pub(super) lang: &'static str,
    pub(super) content: String,
    pub(super) ast: Option<CachedCallerAst>,
}

fn dir_of(rel: &str) -> &str {
    match rel.rsplit_once('/') {
        Some((d, _)) => d,
        None => "",
    }
}

fn rel_no_ext(rel: &str) -> &str {
    match rel.rsplit_once('.') {
        Some((lhs, _)) => lhs,
        None => rel,
    }
}

fn resolve_rel_path(from_file: &str, spec: &str) -> String {
    let mut stack: Vec<&str> = dir_of(from_file).split('/').filter(|s| !s.is_empty()).collect();
    let spec_norm = spec.replace('\\', "/");
    for seg in spec_norm.split('/') {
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

fn strip_js_ext(spec: &str) -> &str {
    for ext in [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"] {
        if let Some(s) = spec.strip_suffix(ext) {
            return s;
        }
    }
    spec
}

fn collect_caller_repo_files(repo_path: &Path, target_lang: &str) -> Vec<CallerRepoFile> {
    let target_family = caller_lang_family(target_lang);
    let started = std::time::Instant::now();
    let mut files = Vec::new();
    let mut entries_visited: usize = 0;
    for entry in walk_repo_files(repo_path, Some(12), false) {
        entries_visited += 1;
        if (entries_visited & 127) == 0
            && started.elapsed().as_millis() as u64 >= MAX_CALLER_SCAN_MS
        {
            break;
        }
        let Some(ext) = entry.path().extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(caller_lang) = detect_language_for_ext(ext) else {
            continue;
        };
        if caller_lang_family(caller_lang) != target_family {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(repo_path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if is_declaration_file(&rel) || is_test_file_path(&rel) {
            continue;
        }
        let Some(content) = read_bounded_source_file(entry.path()) else {
            continue;
        };
        if is_excluded_non_prod_file(&rel, &content) {
            continue;
        }
        files.push(CallerRepoFile {
            rel,
            lang: caller_lang,
            content,
            ast: None,
        });
        if files.len() >= MAX_CALLER_SCAN_FILES {
            break;
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    files
}

fn is_rust_cfg_test_node(node: Node<'_>, src: &[u8]) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let compact: String = node_text(sib, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact == "#[cfg(test)]" || compact.starts_with("#[cfg(all(test,") {
                return true;
            }
        } else if !matches!(sib.kind(), "line_comment" | "block_comment") {
            break;
        }
        prev = sib.prev_sibling();
    }
    false
}

fn count_ast_call_args(args_node: Node<'_>, src: &[u8], grammar_tag: &str) -> Option<usize> {
    // In `tree-sitter-python`, a sole generator expression argument `fn(x for x in xs if c)`
    // sets `call.arguments` directly to `generator_expression` (whose named children are the
    // body + for/if clauses, NOT separate positional args).
    if grammar_tag == "python" && args_node.kind() == "generator_expression" {
        return Some(1);
    }
    let mut count = 0usize;
    let mut sole_is_go_call = false;
    let mut c = args_node.walk();
    for ch in args_node.named_children(&mut c) {
        let k = ch.kind();
        if matches!(k, "comment" | "line_comment" | "block_comment") {
            continue;
        }
        if matches!(k, "list_splat" | "dictionary_splat" | "spread_element") {
            return None;
        }
        if grammar_tag == "go" && node_text(ch, src).trim_end().ends_with("...") {
            return None;
        }
        sole_is_go_call = grammar_tag == "go" && count == 0 && k == "call_expression";
        count += 1;
    }
    // Go multi-return unpack (`Add(pair())`) passes 1 AST arg node representing >= 2 runtime args!
    if grammar_tag == "go" && count == 1 && sole_is_go_call {
        return None;
    }
    Some(count)
}

fn extract_caller_call_site(
    node: Node<'_>,
    src: &[u8],
    grammar_tag: &str,
) -> Option<CallerCallSite> {
    let func_raw = node.child_by_field_name("function")?;
    let args_node = node.child_by_field_name("arguments")?;
    let arg_count = count_ast_call_args(args_node, src, grammar_tag)?;
    let line_no = node.start_position().row + 1;

    // Unwrap Rust turbofish `foo::<T>(...)` / `mod::foo::<T>(...)`.
    let func_node = if grammar_tag == "rust" && func_raw.kind() == "generic_function" {
        func_raw.child_by_field_name("function")?
    } else {
        func_raw
    };

    match (grammar_tag, func_node.kind()) {
        (_, "identifier") => Some(CallerCallSite {
            line_no,
            qualifier: None,
            fn_name: node_text(func_node, src).trim().to_string(),
            arg_count,
            is_rust_scoped: false,
        }),
        ("python", "attribute") => {
            let attr = node_text(func_node.child_by_field_name("attribute")?, src).trim();
            let obj = func_node.child_by_field_name("object")?;
            if matches!(obj.kind(), "identifier" | "attribute") {
                Some(CallerCallSite {
                    line_no,
                    qualifier: Some(node_text(obj, src).trim().to_string()),
                    fn_name: attr.to_string(),
                    arg_count,
                    is_rust_scoped: false,
                })
            } else {
                None
            }
        }
        ("typescript" | "tsx" | "javascript", "member_expression") => {
            let prop = node_text(func_node.child_by_field_name("property")?, src).trim();
            let obj = func_node.child_by_field_name("object")?;
            if obj.kind() == "identifier" {
                Some(CallerCallSite {
                    line_no,
                    qualifier: Some(node_text(obj, src).trim().to_string()),
                    fn_name: prop.to_string(),
                    arg_count,
                    is_rust_scoped: false,
                })
            } else {
                None
            }
        }
        ("go", "selector_expression") => {
            let field = node_text(func_node.child_by_field_name("field")?, src).trim();
            let op = func_node.child_by_field_name("operand")?;
            if op.kind() == "identifier" {
                Some(CallerCallSite {
                    line_no,
                    qualifier: Some(node_text(op, src).trim().to_string()),
                    fn_name: field.to_string(),
                    arg_count,
                    is_rust_scoped: false,
                })
            } else {
                None
            }
        }
        ("rust", "scoped_identifier") => {
            let full = node_text(func_node, src).trim();
            let (prefix, tail) = full.rsplit_once("::")?;
            let qual = prefix.rsplit("::").next().unwrap_or(prefix).trim();
            Some(CallerCallSite {
                line_no,
                qualifier: Some(qual.to_string()),
                fn_name: tail.trim().to_string(),
                arg_count,
                is_rust_scoped: true,
            })
        }
        _ => None,
    }
}

fn parse_caller_ast_once(rel: &str, content: &str, lang: &str) -> CachedCallerAst {
    let mut cached = CachedCallerAst::default();
    let Some((ts_lang, grammar_tag)) = select_ts_language(rel, lang) else {
        return cached;
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(content, None)).flatten() else {
        return cached;
    };
    let root = tree.root_node();
    let src = content.as_bytes();
    if grammar_tag == "rust" {
        let mut rc = root.walk();
        if root.named_children(&mut rc).any(|ch| {
            ch.kind() == "inner_attribute_item"
                && node_text(ch, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    == "#![cfg(test)]"
        }) {
            cached.file_is_cfg_test = true;
            return cached;
        }
    }

    fn walk(
        node: Node<'_>,
        src: &[u8],
        grammar_tag: &str,
        at_top_level: bool,
        out: &mut CachedCallerAst,
    ) {
        if grammar_tag == "rust" && is_rust_cfg_test_node(node, src) {
            return;
        }
        let k = node.kind();

        // Collect top-level defined function names to detect local shadowing.
        if at_top_level {
            let def_name = match (grammar_tag, k) {
                ("python", "function_definition")
                | ("rust", "function_item")
                | ("go", "function_declaration")
                | (
                    "typescript" | "tsx" | "javascript",
                    "function_declaration" | "generator_function_declaration",
                ) => node.child_by_field_name("name").map(|n| node_text(n, src).trim()),
                _ => None,
            };
            if let Some(nm) = def_name
                && !nm.is_empty()
            {
                out.defined_short_names.insert(nm.to_string());
            }
        }

        match (grammar_tag, k) {
            ("python", "import_statement") => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "dotted_name" {
                        let full = node_text(ch, src).trim();
                        // In Python `import a.b` binds `a` (and attribute chain `a.b`), NOT bare `b`!
                        out.imports.push(CallerImport::PyImport {
                            mod_path: full.to_string(),
                            binding: full.to_string(),
                        });
                    } else if ch.kind() == "aliased_import"
                        && let (Some(name), Some(alias)) = (
                            ch.child_by_field_name("name"),
                            ch.child_by_field_name("alias"),
                        )
                    {
                        out.imports.push(CallerImport::PyImport {
                            mod_path: node_text(name, src).trim().to_string(),
                            binding: node_text(alias, src).trim().to_string(),
                        });
                    }
                }
                return;
            }
            ("python", "import_from_statement") => {
                let mut rel_dots = 0usize;
                let mut mod_spec = String::new();
                let mut seen_mod = false;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    match ch.kind() {
                        "relative_import" if !seen_mod => {
                            seen_mod = true;
                            let mut rc = ch.walk();
                            for rch in ch.named_children(&mut rc) {
                                if rch.kind() == "import_prefix" {
                                    rel_dots =
                                        node_text(rch, src).chars().filter(|&x| x == '.').count();
                                } else if rch.kind() == "dotted_name" {
                                    mod_spec = node_text(rch, src).trim().to_string();
                                }
                            }
                        }
                        "dotted_name" if !seen_mod => {
                            seen_mod = true;
                            mod_spec = node_text(ch, src).trim().to_string();
                        }
                        "wildcard_import" => out.imports.push(CallerImport::PyFrom {
                            rel_dots,
                            mod_spec: mod_spec.clone(),
                            orig: String::new(),
                            alias: None,
                            is_wildcard: true,
                        }),
                        "dotted_name" => out.imports.push(CallerImport::PyFrom {
                            rel_dots,
                            mod_spec: mod_spec.clone(),
                            orig: node_text(ch, src).trim().to_string(),
                            alias: None,
                            is_wildcard: false,
                        }),
                        "aliased_import" => {
                            let orig = ch
                                .child_by_field_name("name")
                                .map(|n| node_text(n, src).trim().to_string())
                                .unwrap_or_default();
                            let alias = ch
                                .child_by_field_name("alias")
                                .map(|n| node_text(n, src).trim().to_string());
                            out.imports.push(CallerImport::PyFrom {
                                rel_dots,
                                mod_spec: mod_spec.clone(),
                                orig,
                                alias,
                                is_wildcard: false,
                            });
                        }
                        _ => {}
                    }
                }
                return;
            }
            ("typescript" | "tsx" | "javascript", "import_statement") => {
                let spec = node
                    .child_by_field_name("source")
                    .map(|n| node_text(n, src).trim().trim_matches(['"', '\'']))
                    .unwrap_or("")
                    .to_string();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "import_clause" {
                        let mut ic = ch.walk();
                        for ich in ch.named_children(&mut ic) {
                            if ich.kind() == "namespace_import" {
                                let mut nc = ich.walk();
                                if let Some(id) = ich
                                    .named_children(&mut nc)
                                    .find(|n| n.kind() == "identifier")
                                {
                                    out.imports.push(CallerImport::JsTs {
                                        spec: spec.clone(),
                                        named_orig: None,
                                        alias: Some(node_text(id, src).trim().to_string()),
                                        is_ns_or_default: true,
                                    });
                                }
                            } else if ich.kind() == "identifier" {
                                out.imports.push(CallerImport::JsTs {
                                    spec: spec.clone(),
                                    named_orig: None,
                                    alias: Some(node_text(ich, src).trim().to_string()),
                                    is_ns_or_default: true,
                                });
                            } else if ich.kind() == "named_imports" {
                                let mut nc = ich.walk();
                                for nch in ich.named_children(&mut nc) {
                                    if nch.kind() == "import_specifier"
                                        && let Some(nm) = nch.child_by_field_name("name")
                                    {
                                        out.imports.push(CallerImport::JsTs {
                                            spec: spec.clone(),
                                            named_orig: Some(node_text(nm, src).trim().to_string()),
                                            alias: nch
                                                .child_by_field_name("alias")
                                                .map(|a| node_text(a, src).trim().to_string()),
                                            is_ns_or_default: false,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                return;
            }
            ("rust", "use_declaration") => {
                out.imports.push(CallerImport::RustUse {
                    raw_text: node_text(node, src).trim().to_string(),
                });
                return;
            }
            ("go", "import_spec") => {
                let raw_path = node
                    .child_by_field_name("path")
                    .map(|n| node_text(n, src).trim_matches(['"', '`']).to_string())
                    .unwrap_or_default();
                let alias = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim().to_string());
                out.imports.push(CallerImport::GoImport { raw_path, alias });
                return;
            }
            _ => {}
        }

        let is_call = (grammar_tag == "python" && k == "call")
            || (grammar_tag != "python" && k == "call_expression");
        if is_call && let Some(site) = extract_caller_call_site(node, src, grammar_tag) {
            out.calls.push(site);
        }

        let child_top = at_top_level
            && matches!(
                k,
                "module" | "program" | "source_file" | "export_statement" | "decorated_definition"
            );
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk(ch, src, grammar_tag, child_top, out);
        }
    }

    walk(root, src, grammar_tag, true, &mut cached);
    cached
}

#[derive(Default)]
struct ResolvedBindings {
    direct_fn_imported: bool,
    module_bindings: HashSet<String>,
}

fn py_mod_matches_target(rel_dots: usize, mod_spec: &str, caller_rel: &str, checked_rel: &str) -> bool {
    let resolved_dotted = if rel_dots > 0 {
        let mut parts: Vec<&str> = dir_of(caller_rel).split('/').filter(|s| !s.is_empty()).collect();
        for _ in 1..rel_dots {
            parts.pop();
        }
        if !mod_spec.is_empty() {
            for seg in mod_spec.split('.').filter(|s| !s.is_empty()) {
                parts.push(seg);
            }
        }
        parts.join(".")
    } else {
        mod_spec.to_string()
    };
    if resolved_dotted.is_empty() {
        return false;
    }
    let full = rel_no_ext(checked_rel)
        .trim_end_matches("/__init__")
        .replace('/', ".");
    let logical = module_path_from_rel(checked_rel);
    let stem = Path::new(checked_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let same_dir_stem = dir_of(caller_rel) == dir_of(checked_rel) && resolved_dotted == stem;
    resolved_dotted == full
        || resolved_dotted == logical
        || format!("src.{}", logical) == resolved_dotted
        || format!("lib.{}", logical) == resolved_dotted
        || same_dir_stem
}

fn js_spec_matches_target(spec: &str, caller_rel: &str, checked_rel: &str) -> bool {
    let no_ext = strip_js_ext(spec.trim());
    let target_no_ext = rel_no_ext(checked_rel);
    if no_ext.starts_with('.') {
        let resolved = resolve_rel_path(caller_rel, no_ext);
        return resolved == target_no_ext || format!("{}/index", resolved) == target_no_ext;
    }
    if let Some(rest) = no_ext.strip_prefix("@/").or_else(|| no_ext.strip_prefix("~/")) {
        return rest == target_no_ext
            || format!("src/{}", rest) == target_no_ext
            || format!("{}/index", rest) == target_no_ext
            || format!("src/{}/index", rest) == target_no_ext;
    }
    no_ext == target_no_ext || format!("{}/index", no_ext) == target_no_ext
}

fn resolve_bindings_for_target(
    imports: &[CallerImport],
    caller_rel: &str,
    checked_rel: &str,
    short_name: &str,
) -> ResolvedBindings {
    let mut b = ResolvedBindings::default();
    let target_stem = Path::new(checked_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let target_dir = dir_of(checked_rel);
    let parent_mod = Path::new(checked_rel)
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let rust_use_targets_file = |raw: &str| -> bool {
        let t = raw.trim().trim_start_matches("pub ").trim_start_matches("use ").trim();
        if t.starts_with("std::") || t.starts_with("core::") || t.starts_with("alloc::") {
            return false;
        }
        if !target_stem.is_empty() && !matches!(target_stem, "mod" | "lib" | "main") {
            return contains_word_ci(t, target_stem);
        }
        if matches!(target_stem, "mod") && !parent_mod.is_empty() {
            return contains_word_ci(t, parent_mod);
        }
        t.starts_with("crate::") || t.starts_with("super::") || t.starts_with("self::")
    };

    for imp in imports {
        match imp {
            CallerImport::PyImport { mod_path, binding } => {
                if py_mod_matches_target(0, mod_path, caller_rel, checked_rel) {
                    b.module_bindings.insert(binding.clone());
                }
            }
            CallerImport::PyFrom {
                rel_dots,
                mod_spec,
                orig,
                alias,
                is_wildcard,
            } => {
                let mod_hit = py_mod_matches_target(*rel_dots, mod_spec, caller_rel, checked_rel);
                if mod_hit
                    && (*is_wildcard
                        || (orig == short_name && alias.as_deref().is_none_or(|a| a == short_name)))
                {
                    b.direct_fn_imported = true;
                } else if !orig.is_empty() {
                    let sub = if mod_spec.is_empty() {
                        orig.clone()
                    } else {
                        format!("{}.{}", mod_spec, orig)
                    };
                    if py_mod_matches_target(*rel_dots, &sub, caller_rel, checked_rel) {
                        b.module_bindings
                            .insert(alias.clone().unwrap_or_else(|| orig.clone()));
                    }
                }
            }
            CallerImport::JsTs {
                spec,
                named_orig,
                alias,
                is_ns_or_default,
            } => {
                if js_spec_matches_target(spec, caller_rel, checked_rel) {
                    if *is_ns_or_default {
                        if let Some(a) = alias {
                            b.module_bindings.insert(a.clone());
                        }
                    } else if named_orig.as_deref() == Some(short_name) && alias.is_none() {
                        b.direct_fn_imported = true;
                    }
                }
            }
            CallerImport::RustUse { raw_text } => {
                if rust_use_targets_file(raw_text) {
                    if contains_word_ci(raw_text, short_name) || raw_text.contains("::*") {
                        b.direct_fn_imported = true;
                    }
                    if let Some((_, rhs)) = raw_text.rsplit_once(" as ") {
                        let a = rhs.trim().trim_end_matches(';').trim();
                        if !a.is_empty() {
                            b.module_bindings.insert(a.to_string());
                        }
                    } else if let Some(tail) = raw_text
                        .trim_end_matches(';')
                        .trim()
                        .rsplit("::")
                        .next()
                        .map(str::trim)
                        && tail == target_stem
                    {
                        b.module_bindings.insert(tail.to_string());
                    }
                }
            }
            CallerImport::GoImport { raw_path, alias } => {
                let pkg_hit = !target_dir.is_empty()
                    && (raw_path == target_dir || raw_path.ends_with(&format!("/{}", target_dir)));
                if pkg_hit {
                    match alias.as_deref() {
                        Some(".") => b.direct_fn_imported = true,
                        Some(a) if a != "_" => {
                            b.module_bindings.insert(a.to_string());
                        }
                        None => {
                            if let Some(seg) = raw_path.rsplit('/').next() {
                                b.module_bindings.insert(seg.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    b
}

fn check_caller_signature_breakages(
    caller_files: &mut [CallerRepoFile],
    checked_rel: &str,
    fn_span: &FunctionSpan,
    sig: ParsedSigArity,
    lang: &str,
) -> Vec<CodeViolation> {
    let short_name = fn_span.name.as_str();
    let target_stem = Path::new(checked_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let target_dir = dir_of(checked_rel);
    let call_needle = format!("{}(", short_name);
    let rust_turbo_needle = if lang == "rust" {
        Some(format!("{}::<", short_name))
    } else {
        None
    };

    let mut violations = Vec::new();
    for caller in caller_files.iter_mut() {
        if caller_lang_family(caller.lang) != caller_lang_family(lang) {
            continue;
        }
        let has_hit = caller.content.contains(&call_needle)
            || rust_turbo_needle
                .as_deref()
                .is_some_and(|n| caller.content.contains(n));
        if !has_hit {
            continue;
        }
        let same_go_pkg =
            lang == "go" && caller.rel != checked_rel && dir_of(&caller.rel) == target_dir;
        let same_scope = caller.rel == checked_rel || same_go_pkg;

        let ast = caller
            .ast
            .get_or_insert_with(|| parse_caller_ast_once(&caller.rel, &caller.content, caller.lang));
        if ast.file_is_cfg_test {
            continue;
        }
        if !same_scope && ast.defined_short_names.contains(short_name) {
            continue;
        }

        let bindings = if same_scope {
            ResolvedBindings::default()
        } else {
            let b = resolve_bindings_for_target(&ast.imports, &caller.rel, checked_rel, short_name);
            if !b.direct_fn_imported && b.module_bindings.is_empty() {
                continue;
            }
            b
        };

        let mut file_hits = 0usize;
        for site in &ast.calls {
            if file_hits >= 10 {
                break;
            }
            if site.fn_name != short_name {
                continue;
            }
            if caller.rel == checked_rel
                && site.line_no >= fn_span.start
                && site.line_no <= fn_span.end
            {
                continue;
            }
            let matched = match &site.qualifier {
                None => same_scope || bindings.direct_fn_imported,
                Some(q) if site.is_rust_scoped => {
                    // Reject uppercase-leading Rust type paths (`Config::load`) to avoid struct-method FP!
                    !q.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        && (bindings.module_bindings.contains(q)
                            || (!target_stem.is_empty() && q == target_stem)
                            || matches!(q.as_str(), "self" | "super" | "crate"))
                }
                Some(q) => bindings.module_bindings.contains(q),
            };
            if matched
                && (site.arg_count < sig.min_arity || site.arg_count > sig.max_arity)
                && !is_line_suppressed(&caller.content, Some(site.line_no), "CALLER_SIGNATURE_BREAKAGE")
            {
                file_hits += 1;
                violations.push(CodeViolation {
                    rule_id: "CALLER_SIGNATURE_BREAKAGE".to_string(),
                    severity: "error".to_string(),
                    file: caller.rel.clone(),
                    symbol: Some(fn_span.name.clone()),
                    line: Some(site.line_no),
                    message: format!(
                        "Caller `{}` passes {} argument(s) to `{}`, which now expects {}..={} parameter(s).",
                        caller.rel, site.arg_count, fn_span.name, sig.min_arity, sig.max_arity
                    ),
                    remediation: format!(
                        "Update call site `{}:{}` to match the updated signature of `{}`.",
                        caller.rel, site.line_no, fn_span.name
                    ),
                });
            }
        }
    }

    violations
}

/// Runs diff-aware `CALLER_SIGNATURE_BREAKAGE` checks for all eligible public free functions
/// defined in `norm_file`.
pub(super) fn check_caller_breakages_for_file(
    repo_path: &Path,
    caller_repo_files: &mut HashMap<&'static str, Vec<CallerRepoFile>>,
    norm_file: &str,
    content: &str,
    lang: &str,
    functions: &[FunctionSpan],
    changed_lines: Option<&HashMap<String, HashSet<usize>>>,
) -> Vec<CodeViolation> {
    if is_test_file_path(norm_file) {
        return Vec::new();
    }
    // Skip overloaded/duplicate-named functions in the same file (e.g., Python `@overload` / TS overloads).
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for f in functions {
        *name_counts.entry(f.name.as_str()).or_insert(0) += 1;
    }

    let empty_changed = HashSet::new();
    let file_changed = changed_lines.map(|m| m.get(norm_file).unwrap_or(&empty_changed));
    let other_changed_files_exist = changed_lines.is_some_and(|m| m.keys().any(|k| k != norm_file));
    let lang_family = caller_lang_family(lang);
    let mut out = Vec::new();

    for fn_span in functions {
        if name_counts.get(fn_span.name.as_str()).copied().unwrap_or(0) > 1
            || !is_public_free_function(fn_span, lang)
        {
            continue;
        }
        let Some((sig, sig_rel_end)) = parse_fn_arity_and_sig_lines_ast(fn_span, norm_file, lang)
        else {
            continue;
        };
        let target_sig_changed = file_changed.is_none_or(|ch| {
            let sig_end = fn_span.start.saturating_add(sig_rel_end).min(fn_span.end);
            (fn_span.start..=sig_end).any(|l| ch.contains(&l))
        });

        let caller_breaks = if target_sig_changed {
            let repo_callers = caller_repo_files
                .entry(lang_family)
                .or_insert_with(|| collect_caller_repo_files(repo_path, lang));
            check_caller_signature_breakages(repo_callers, norm_file, fn_span, sig, lang)
        } else if other_changed_files_exist
            && let Some(changed_map) = changed_lines
        {
            let mut diff_callers_owned: Vec<CallerRepoFile> = changed_map
                .keys()
                .filter(|k| *k != norm_file)
                .filter_map(|rel| {
                    let safe = sanitize_repo_relative_path(repo_path, rel)?;
                    if is_declaration_file(&safe) || is_test_file_path(&safe) {
                        return None;
                    }
                    let abs = repo_path.join(&safe);
                    let ext = abs.extension().and_then(|s| s.to_str())?;
                    let clang = detect_language_for_ext(ext)?;
                    if caller_lang_family(clang) != lang_family {
                        return None;
                    }
                    let ctext = read_bounded_source_file(&abs)?;
                    if is_excluded_non_prod_file(&safe, &ctext) {
                        return None;
                    }
                    Some(CallerRepoFile {
                        rel: safe,
                        lang: clang,
                        content: ctext,
                        ast: None,
                    })
                })
                .collect();
            check_caller_signature_breakages(&mut diff_callers_owned, norm_file, fn_span, sig, lang)
        } else {
            Vec::new()
        };

        for cb in caller_breaks {
            if is_line_suppressed(content, Some(fn_span.start), &cb.rule_id) {
                continue;
            }
            if let Some(changed_map) = changed_lines {
                let caller_line_changed = cb.line.is_some_and(|ln| {
                    changed_map
                        .get(&cb.file)
                        .is_some_and(|s| s.contains(&ln))
                });
                if !target_sig_changed && !caller_line_changed {
                    continue;
                }
            }
            out.push(cb);
        }
    }

    out
}
