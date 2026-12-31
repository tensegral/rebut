use super::symbols::{collect_defined_symbols_core4, flatten_rust_use_tree};
use crate::analyzers::git_diff::{is_supported_code_file, lang_family_for_path};
use crate::foundation::text::{is_test_file_path, is_test_helper_path, module_path_from_rel};
use crate::foundation::ts_lang::{
    detect_language_for_ext, node_text, select_ts_language, with_ts_parser,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

#[derive(Debug, Clone, Default)]
pub(super) struct LocalImportRef {
    pub whole_file: bool,
    pub named_symbols: HashSet<String>,
}

#[derive(Debug, Default)]
pub(super) struct CollectedLocalImports {
    pub refs: BTreeMap<String, LocalImportRef>,
    /// True when the test imports an unresolved local path alias (e.g., `@/foo` or `~/bar`
    /// that did not match a known file), forcing Stage 4 to fail closed instead of dropping it.
    pub has_unresolved_local: bool,
}

pub(super) fn dir_of(rel: &str) -> &str {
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

fn unquote_lit(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn resolve_rel_spec(src_rel: &str, spec: &str) -> String {
    let mut stack: Vec<&str> = dir_of(src_rel).split('/').filter(|s| !s.is_empty()).collect();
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

fn strip_js_ts_ext(spec: &str) -> &str {
    for ext in [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"] {
        if let Some(s) = spec.strip_suffix(ext) {
            return s;
        }
    }
    spec
}

pub(super) fn is_prod_core4_file(rel: &str) -> bool {
    is_supported_code_file(rel) && !is_test_file_path(rel) && !is_test_helper_path(rel)
}

fn add_import_ref(
    map: &mut BTreeMap<String, LocalImportRef>,
    prod_file: String,
    whole_file: bool,
    symbols: impl IntoIterator<Item = String>,
) {
    let entry = map.entry(prod_file).or_default();
    entry.whole_file |= whole_file;
    for s in symbols {
        if !s.is_empty() {
            entry.named_symbols.insert(s);
        }
    }
}

const PYTHON_STDLIB_TOP_MODULES: &[&str] = &[
    "abc", "argparse", "array", "ast", "asyncio", "base64", "binascii", "bisect", "builtins",
    "cmath", "cmd", "code", "codecs", "collections", "configparser", "contextlib", "copy", "csv",
    "dataclasses", "datetime", "decimal", "difflib", "dis", "email", "enum", "errno", "fnmatch",
    "fractions", "functools", "gc", "gettext", "glob", "graphlib", "gzip", "hashlib", "heapq",
    "hmac", "html", "http", "importlib", "inspect", "io", "ipaddress", "itertools", "json",
    "locale", "logging", "math", "multiprocessing", "numbers", "operator", "os", "pathlib",
    "pickle", "pkgutil", "platform", "pprint", "pytest", "queue", "random", "re", "runpy",
    "sched", "secrets", "select", "selectors", "shutil", "signal", "site", "socket", "sqlite3",
    "ssl", "stat", "statistics", "string", "struct", "subprocess", "sys", "sysconfig", "tarfile",
    "tempfile", "textwrap", "threading", "time", "tokenize", "tomllib", "traceback", "types",
    "typing", "unicodedata", "unittest", "urllib", "uuid", "warnings", "weakref", "xml",
    "zipfile", "zlib", "zoneinfo",
];

fn match_python_module_to_prod(mod_dotted: &str, py_prod: &[String]) -> Vec<String> {
    if mod_dotted.is_empty() {
        return Vec::new();
    }
    let is_bare_stdlib =
        !mod_dotted.contains('.') && PYTHON_STDLIB_TOP_MODULES.contains(&mod_dotted);
    let mut matched = Vec::new();
    for p in py_prod {
        let no_ext = rel_no_ext(p);
        let full_dotted = no_ext.trim_end_matches("/__init__").replace('/', ".");
        let logical = module_path_from_rel(p);
        if full_dotted == mod_dotted
            || (!is_bare_stdlib && logical == mod_dotted)
            || format!("src.{}", logical) == mod_dotted
            || format!("lib.{}", logical) == mod_dotted
        {
            matched.push(p.clone());
        }
    }
    matched
}

fn collect_python_local_imports(
    root: Node<'_>,
    src: &[u8],
    test_path: &str,
    prod_files: &[String],
    out: &mut CollectedLocalImports,
) {
    let py_prod: Vec<String> = prod_files
        .iter()
        .filter(|p| p.ends_with(".py"))
        .cloned()
        .collect();
    if py_prod.is_empty() {
        return;
    }

    fn walk(
        node: Node<'_>,
        src: &[u8],
        test_path: &str,
        py_prod: &[String],
        out: &mut BTreeMap<String, LocalImportRef>,
    ) {
        match node.kind() {
            "import_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    let mod_name = match ch.kind() {
                        "dotted_name" => node_text(ch, src).trim(),
                        "aliased_import" => ch
                            .child_by_field_name("name")
                            .map(|n| node_text(n, src).trim())
                            .unwrap_or(""),
                        _ => "",
                    };
                    for m in match_python_module_to_prod(mod_name, py_prod) {
                        add_import_ref(out, m, true, []);
                    }
                }
                return;
            }
            "import_from_statement" => {
                let mut rel_dots = 0usize;
                let mut mod_spec = String::new();
                let mut is_wildcard = false;
                let mut imported_names: Vec<String> = Vec::new();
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
                        "wildcard_import" => is_wildcard = true,
                        "dotted_name" => {
                            let nm = node_text(ch, src).trim();
                            if !nm.is_empty() {
                                imported_names.push(nm.to_string());
                            }
                        }
                        "aliased_import" => {
                            if let Some(n) = ch.child_by_field_name("name") {
                                let nm = node_text(n, src).trim();
                                if !nm.is_empty() {
                                    imported_names.push(nm.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let resolved_mod = if rel_dots > 0 {
                    let mut parts: Vec<&str> = dir_of(test_path)
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .collect();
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
                    mod_spec
                };

                let direct_matches = match_python_module_to_prod(&resolved_mod, py_prod);
                let mut matched_submodules: HashSet<String> = HashSet::new();
                for nm in &imported_names {
                    let sub_dotted = if resolved_mod.is_empty() {
                        nm.clone()
                    } else {
                        format!("{}.{}", resolved_mod, nm)
                    };
                    for sub_file in match_python_module_to_prod(&sub_dotted, py_prod) {
                        matched_submodules.insert(nm.clone());
                        add_import_ref(out, sub_file, true, []);
                    }
                }
                let remaining_syms: Vec<String> = imported_names
                    .into_iter()
                    .filter(|nm| !matched_submodules.contains(nm))
                    .collect();
                for m in direct_matches {
                    if is_wildcard {
                        add_import_ref(out, m, true, []);
                    } else if !remaining_syms.is_empty() {
                        add_import_ref(out, m, false, remaining_syms.clone());
                    } else if matched_submodules.is_empty() {
                        add_import_ref(out, m, true, []);
                    }
                }
                return;
            }
            _ => {}
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk(ch, src, test_path, py_prod, out);
        }
    }

    walk(root, src, test_path, &py_prod, &mut out.refs);
}

enum JsTsResolvedSpec {
    Matched(Vec<String>),
    UnresolvedLocalAlias,
    External,
}

fn resolve_js_ts_specifier(spec: &str, test_path: &str, js_prod: &[String]) -> JsTsResolvedSpec {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return JsTsResolvedSpec::External;
    }
    let no_ext = strip_js_ts_ext(trimmed);
    let mut candidates = Vec::new();
    let is_local_alias = no_ext.starts_with("@/") || no_ext.starts_with("~/");
    if no_ext.starts_with('.') {
        candidates.push(resolve_rel_spec(test_path, no_ext));
    } else if no_ext.starts_with('/') {
        candidates.push(no_ext.trim_start_matches('/').to_string());
    } else if is_local_alias {
        let rest = &no_ext[2..];
        candidates.push(rest.to_string());
        candidates.push(format!("src/{}", rest));
    } else if no_ext.contains('/') && !no_ext.starts_with('@') {
        candidates.push(no_ext.to_string());
    } else {
        return JsTsResolvedSpec::External;
    }
    let matched: Vec<String> = js_prod
        .iter()
        .filter(|p| {
            let pe = rel_no_ext(p);
            candidates
                .iter()
                .any(|t| pe == t || pe == format!("{}/index", t))
        })
        .cloned()
        .collect();
    if !matched.is_empty() {
        JsTsResolvedSpec::Matched(matched)
    } else if is_local_alias {
        JsTsResolvedSpec::UnresolvedLocalAlias
    } else {
        JsTsResolvedSpec::External
    }
}

fn collect_js_ts_local_imports(
    root: Node<'_>,
    src: &[u8],
    test_path: &str,
    prod_files: &[String],
    out: &mut CollectedLocalImports,
) {
    let js_prod: Vec<String> = prod_files
        .iter()
        .filter(|p| lang_family_for_path(p) == "js_ts")
        .cloned()
        .collect();
    if js_prod.is_empty() {
        return;
    }

    fn walk(
        node: Node<'_>,
        src: &[u8],
        test_path: &str,
        js_prod: &[String],
        out: &mut CollectedLocalImports,
    ) {
        match node.kind() {
            "import_statement" => {
                if let Some(source_node) = node.child_by_field_name("source") {
                    let spec = unquote_lit(node_text(source_node, src));
                    match resolve_js_ts_specifier(&spec, test_path, js_prod) {
                        JsTsResolvedSpec::UnresolvedLocalAlias => out.has_unresolved_local = true,
                        JsTsResolvedSpec::External => {}
                        JsTsResolvedSpec::Matched(targets) => {
                            let mut whole_file = false;
                            let mut named = Vec::new();
                            let mut has_clause = false;
                            let mut c = node.walk();
                            for ch in node.named_children(&mut c) {
                                if ch.kind() == "import_clause" {
                                    has_clause = true;
                                    let mut ic = ch.walk();
                                    for ich in ch.named_children(&mut ic) {
                                        match ich.kind() {
                                            "identifier" | "namespace_import" => whole_file = true,
                                            "named_imports" => {
                                                let mut nc = ich.walk();
                                                for nch in ich.named_children(&mut nc) {
                                                    if nch.kind() == "import_specifier"
                                                        && let Some(nm) =
                                                            nch.child_by_field_name("name")
                                                    {
                                                        let t = node_text(nm, src).trim();
                                                        if !t.is_empty() {
                                                            named.push(t.to_string());
                                                        }
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            if !has_clause || named.is_empty() {
                                whole_file = true;
                            }
                            for t in targets {
                                add_import_ref(&mut out.refs, t, whole_file, named.clone());
                            }
                        }
                    }
                }
                return;
            }
            "call_expression" => {
                let callee = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                if matches!(callee, "require" | "import")
                    && let Some(args) = node.child_by_field_name("arguments")
                    && let Some(first) = args.named_children(&mut args.walk()).next()
                    && matches!(first.kind(), "string" | "template_string")
                {
                    let spec = unquote_lit(node_text(first, src));
                    match resolve_js_ts_specifier(&spec, test_path, js_prod) {
                        JsTsResolvedSpec::UnresolvedLocalAlias => out.has_unresolved_local = true,
                        JsTsResolvedSpec::External => {}
                        JsTsResolvedSpec::Matched(targets) => {
                            let mut whole_file = true;
                            let mut named = Vec::new();
                            if let Some(parent) = node.parent()
                                && parent.kind() == "variable_declarator"
                                && let Some(lhs) = parent.child_by_field_name("name")
                                && lhs.kind() == "object_pattern"
                            {
                                let mut has_wildcard_or_unknown = false;
                                let mut oc = lhs.walk();
                                for och in lhs.named_children(&mut oc) {
                                    match och.kind() {
                                        "shorthand_property_identifier_pattern" => {
                                            let nm = node_text(och, src).trim();
                                            if !nm.is_empty() {
                                                named.push(nm.to_string());
                                            }
                                        }
                                        "pair_pattern" => {
                                            if let Some(key) = och.child_by_field_name("key") {
                                                let nm = node_text(key, src).trim();
                                                if !nm.is_empty() {
                                                    named.push(nm.to_string());
                                                }
                                            } else {
                                                has_wildcard_or_unknown = true;
                                            }
                                        }
                                        "object_assignment_pattern" => {
                                            if let Some(l) = och.child_by_field_name("left") {
                                                let nm = node_text(l, src).trim();
                                                if !nm.is_empty() {
                                                    named.push(nm.to_string());
                                                }
                                            } else {
                                                has_wildcard_or_unknown = true;
                                            }
                                        }
                                        _ => has_wildcard_or_unknown = true,
                                    }
                                }
                                if !named.is_empty() && !has_wildcard_or_unknown {
                                    whole_file = false;
                                }
                            }
                            for t in targets {
                                add_import_ref(&mut out.refs, t, whole_file, named.clone());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk(ch, src, test_path, js_prod, out);
        }
    }

    walk(root, src, test_path, &js_prod, out);
}

/// Maps each local Cargo crate name (normalized with `_`) to its crate directory (`""` for root).
fn parse_rust_crate_roots<FBase: Fn(&str) -> Option<String>>(
    test_path: &str,
    base_repo_files: &[String],
    read_base: &FBase,
) -> (HashMap<String, String>, Option<String>) {
    let mut map = HashMap::new();
    let mut owning_crate_dir: Option<String> = None;
    let mut cur = dir_of(test_path);
    loop {
        let cand = if cur.is_empty() {
            "Cargo.toml".to_string()
        } else {
            format!("{}/Cargo.toml", cur)
        };
        if let Some(raw_toml) = read_base(&cand)
            && let Ok(val) = raw_toml.parse::<toml::Value>()
        {
            if owning_crate_dir.is_none() && val.get("package").is_some() {
                owning_crate_dir = Some(cur.to_string());
            }
            if let Some(pkg) = val
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
            {
                map.insert(pkg.replace('-', "_"), cur.to_string());
            }
            if let Some(lib) = val
                .get("lib")
                .and_then(|l| l.get("name"))
                .and_then(|n| n.as_str())
            {
                map.insert(lib.replace('-', "_"), cur.to_string());
            }
        }
        if cur.is_empty() {
            break;
        }
        cur = dir_of(cur);
    }

    // Also index any sibling workspace Cargo.toml files present in `base_repo_files`.
    for f in base_repo_files {
        if (f == "Cargo.toml" || f.ends_with("/Cargo.toml"))
            && let Some(raw_toml) = read_base(f)
            && let Ok(val) = raw_toml.parse::<toml::Value>()
        {
            let dir = dir_of(f).to_string();
            if let Some(pkg) = val
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
            {
                map.entry(pkg.replace('-', "_")).or_insert_with(|| dir.clone());
            }
            if let Some(lib) = val
                .get("lib")
                .and_then(|l| l.get("name"))
                .and_then(|n| n.as_str())
            {
                map.entry(lib.replace('-', "_")).or_insert_with(|| dir.clone());
            }
        }
    }
    (map, owning_crate_dir)
}

fn resolve_rust_mod_path_in_crate(
    crate_dir: &str,
    mod_segs: &[String],
    rs_prod: &[String],
) -> Vec<String> {
    let prefix = if crate_dir.is_empty() {
        "src".to_string()
    } else {
        format!("{}/src", crate_dir)
    };
    if mod_segs.is_empty() {
        let lib_p = format!("{}/lib.rs", prefix);
        if rs_prod.iter().any(|p| p == &lib_p) {
            return vec![lib_p];
        }
        let main_p = format!("{}/main.rs", prefix);
        if rs_prod.iter().any(|p| p == &main_p) {
            return vec![main_p];
        }
        return Vec::new();
    }
    let joined = mod_segs.join("/");
    let f1 = format!("{}/{}.rs", prefix, joined);
    let f2 = format!("{}/{}/mod.rs", prefix, joined);
    rs_prod
        .iter()
        .filter(|p| **p == f1 || **p == f2)
        .cloned()
        .collect()
}

fn resolve_rust_relative_mod_path(
    test_path: &str,
    super_pops: usize,
    mod_segs: &[String],
    rs_prod: &[String],
) -> Vec<String> {
    let mut stack: Vec<&str> = dir_of(test_path).split('/').filter(|s| !s.is_empty()).collect();
    for _ in 0..super_pops {
        stack.pop();
    }
    for seg in mod_segs {
        stack.push(seg.as_str());
    }
    if stack.is_empty() {
        return Vec::new();
    }
    let joined = stack.join("/");
    let f1 = format!("{}.rs", joined);
    let f2 = format!("{}/mod.rs", joined);
    rs_prod
        .iter()
        .filter(|p| **p == f1 || **p == f2)
        .cloned()
        .collect()
}

fn collect_rust_local_imports<FBase: Fn(&str) -> Option<String>>(
    root: Node<'_>,
    src: &[u8],
    test_path: &str,
    base_repo_files: &[String],
    prod_files: &[String],
    read_base: &FBase,
    out: &mut CollectedLocalImports,
) {
    let rs_prod: Vec<String> = prod_files
        .iter()
        .filter(|p| p.ends_with(".rs"))
        .cloned()
        .collect();
    if rs_prod.is_empty() {
        return;
    }
    let (crate_roots, owning_crate_dir) =
        parse_rust_crate_roots(test_path, base_repo_files, read_base);

    fn walk_uses(node: Node<'_>, src: &[u8], paths: &mut Vec<Vec<String>>) {
        if node.kind() == "use_declaration" {
            if let Some(arg) = node.child_by_field_name("argument") {
                flatten_rust_use_tree(arg, src, &[], paths);
            }
            return;
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk_uses(ch, src, paths);
        }
    }

    let mut paths = Vec::new();
    walk_uses(root, src, &mut paths);

    for segs in paths {
        if segs.is_empty() {
            continue;
        }
        let first = segs[0].as_str();
        if matches!(first, "std" | "core" | "alloc") {
            continue;
        }
        let is_wild = segs.last().map(String::as_str) == Some("*");
        let trimmed_end = if is_wild || segs.last().map(String::as_str) == Some("self") {
            &segs[..segs.len() - 1]
        } else {
            &segs[..]
        };

        if matches!(first, "self" | "super") {
            let mut pops = 0usize;
            let mut idx = 0usize;
            while idx < trimmed_end.len() {
                match trimmed_end[idx].as_str() {
                    "super" => {
                        pops += 1;
                        idx += 1;
                    }
                    "self" => idx += 1,
                    _ => break,
                }
            }
            let rel_segs = &trimmed_end[idx..];
            let direct = resolve_rust_relative_mod_path(test_path, pops, rel_segs, &rs_prod);
            if !direct.is_empty() {
                for m in direct {
                    add_import_ref(&mut out.refs, m, true, []);
                }
                continue;
            }
            if !is_wild && let Some((sym, mod_prefix)) = rel_segs.split_last() {
                for m in resolve_rust_relative_mod_path(test_path, pops, mod_prefix, &rs_prod) {
                    add_import_ref(&mut out.refs, m, false, [sym.clone()]);
                }
            }
            continue;
        }

        let crate_dir_opt = if first == "crate" {
            Some(owning_crate_dir.clone().unwrap_or_default())
        } else {
            crate_roots.get(first).cloned()
        };
        let Some(crate_dir) = crate_dir_opt else {
            continue;
        };
        let effective = if trimmed_end.len() > 1 {
            &trimmed_end[1..]
        } else {
            &[]
        };
        if effective.is_empty() && !is_wild {
            continue;
        }

        let direct_mod = resolve_rust_mod_path_in_crate(&crate_dir, effective, &rs_prod);
        if !direct_mod.is_empty() {
            for m in direct_mod {
                add_import_ref(&mut out.refs, m, true, []);
            }
            continue;
        }

        if !is_wild && let Some((sym, mod_prefix)) = effective.split_last() {
            for m in resolve_rust_mod_path_in_crate(&crate_dir, mod_prefix, &rs_prod) {
                add_import_ref(&mut out.refs, m, false, [sym.clone()]);
            }
        }
    }
}

/// Walks parent directories from `test_path` to root for the nearest `go.mod`, returning
/// `(module_dir, module_import_prefix)`.
fn parse_go_module_info<FBase: Fn(&str) -> Option<String>>(
    test_path: &str,
    read_base: &FBase,
) -> Option<(String, String)> {
    let mut cur = dir_of(test_path);
    loop {
        let cand = if cur.is_empty() {
            "go.mod".to_string()
        } else {
            format!("{}/go.mod", cur)
        };
        if let Some(raw_mod) = read_base(&cand) {
            for line in raw_mod.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("module ") {
                    let m = rest.split_whitespace().next().unwrap_or("").trim();
                    if !m.is_empty() {
                        return Some((cur.to_string(), m.trim_end_matches('/').to_string()));
                    }
                }
            }
        }
        if cur.is_empty() {
            break;
        }
        cur = dir_of(cur);
    }
    None
}

fn collect_go_ident_and_selector_refs(
    node: Node<'_>,
    src: &[u8],
    idents: &mut HashSet<String>,
    selectors: &mut HashMap<String, HashSet<String>>,
) {
    let k = node.kind();
    if matches!(
        k,
        "comment" | "interpreted_string_literal" | "raw_string_literal" | "import_declaration"
    ) {
        return;
    }
    if k == "selector_expression" {
        if let (Some(op), Some(field)) = (
            node.child_by_field_name("operand"),
            node.child_by_field_name("field"),
        ) {
            if op.kind() == "identifier" {
                selectors
                    .entry(node_text(op, src).trim().to_string())
                    .or_default()
                    .insert(node_text(field, src).trim().to_string());
            }
            // Walk ONLY the operand for bare identifiers, never the selector's `.field` name!
            collect_go_ident_and_selector_refs(op, src, idents, selectors);
        }
        return;
    }
    if k == "identifier" {
        let txt = node_text(node, src).trim();
        if !txt.is_empty() {
            idents.insert(txt.to_string());
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_go_ident_and_selector_refs(ch, src, idents, selectors);
    }
}

fn collect_go_local_imports<FBase: Fn(&str) -> Option<String>>(
    root: Node<'_>,
    src: &[u8],
    test_path: &str,
    prod_files: &[String],
    read_base: &FBase,
    out: &mut CollectedLocalImports,
) {
    let go_prod: Vec<String> = prod_files
        .iter()
        .filter(|p| p.ends_with(".go"))
        .cloned()
        .collect();
    if go_prod.is_empty() {
        return;
    }

    let mut pkg_name = String::new();
    let mut import_specs: Vec<(Option<String>, String)> = Vec::new();
    let mut rc = root.walk();
    for ch in root.named_children(&mut rc) {
        if ch.kind() == "package_clause" {
            let mut pc = ch.walk();
            if let Some(id) = ch
                .named_children(&mut pc)
                .find(|n| n.kind() == "package_identifier")
            {
                pkg_name = node_text(id, src).trim().to_string();
            }
        } else if ch.kind() == "import_declaration" {
            fn gather_specs(n: Node<'_>, src: &[u8], specs: &mut Vec<(Option<String>, String)>) {
                if n.kind() == "import_spec" {
                    let alias = n
                        .child_by_field_name("name")
                        .map(|a| node_text(a, src).trim().to_string());
                    if let Some(pnode) = n.child_by_field_name("path") {
                        specs.push((alias, unquote_lit(node_text(pnode, src))));
                    }
                    return;
                }
                let mut c = n.walk();
                for ch in n.named_children(&mut c) {
                    gather_specs(ch, src, specs);
                }
            }
            gather_specs(ch, src, &mut import_specs);
        }
    }

    let mut idents = HashSet::new();
    let mut selectors: HashMap<String, HashSet<String>> = HashMap::new();
    collect_go_ident_and_selector_refs(root, src, &mut idents, &mut selectors);

    // 1. White-box same-package Go test (`package foo`, NOT `package foo_test`)
    if !pkg_name.is_empty() && !pkg_name.ends_with("_test") {
        let test_dir = dir_of(test_path);
        let test_own_defs = collect_defined_symbols_core4(
            std::str::from_utf8(src).unwrap_or(""),
            test_path,
            "go",
        )
        .map(|m| m.syms)
        .unwrap_or_default();
        for f in go_prod.iter().filter(|p| dir_of(p) == test_dir) {
            if let Some(base_f) = read_base(f)
                && let Some(defs) = collect_defined_symbols_core4(&base_f, f, "go")
            {
                let used: Vec<String> = defs
                    .syms
                    .into_iter()
                    .filter(|d| !test_own_defs.contains(d) && idents.contains(d))
                    .collect();
                if !used.is_empty() {
                    add_import_ref(&mut out.refs, f.clone(), false, used);
                }
            }
        }
    }

    // 2. Explicit local `import_spec` packages (with nearest nested `go.mod` resolution)
    let mod_info = parse_go_module_info(test_path, read_base);
    for (alias_opt, imp_path) in import_specs {
        let rel_pkg_dir = if let Some((ref mod_dir, ref mp)) = mod_info {
            let sub_rel = if imp_path == *mp {
                Some(String::new())
            } else {
                imp_path.strip_prefix(&format!("{}/", mp)).map(ToString::to_string)
            };
            sub_rel.map(|s| match (mod_dir.is_empty(), s.is_empty()) {
                (true, _) => s,
                (false, true) => mod_dir.clone(),
                (false, false) => format!("{}/{}", mod_dir, s),
            })
        } else if imp_path.contains('/') {
            go_prod
                .iter()
                .map(|p| dir_of(p))
                .find(|d| !d.is_empty() && (imp_path == *d || imp_path.ends_with(&format!("/{}", d))))
                .map(ToString::to_string)
        } else {
            None
        };
        let Some(pkg_dir) = rel_pkg_dir else {
            continue;
        };
        let pkg_files: Vec<String> = go_prod
            .iter()
            .filter(|p| dir_of(p) == pkg_dir)
            .cloned()
            .collect();
        if pkg_files.is_empty() {
            continue;
        }
        if matches!(alias_opt.as_deref(), Some(".") | Some("_")) {
            for f in pkg_files {
                add_import_ref(&mut out.refs, f, true, []);
            }
            continue;
        }
        let binding = alias_opt
            .as_deref()
            .unwrap_or_else(|| imp_path.rsplit('/').next().unwrap_or(&imp_path));
        let ref_syms = selectors.get(binding);
        let Some(syms) = ref_syms.filter(|s| !s.is_empty()) else {
            for f in pkg_files {
                add_import_ref(&mut out.refs, f, true, []);
            }
            continue;
        };
        let mut sym_matched = HashSet::new();
        for f in &pkg_files {
            if let Some(base_f) = read_base(f)
                && let Some(defs) = collect_defined_symbols_core4(&base_f, f, "go")
            {
                let hits: Vec<String> = syms
                    .iter()
                    .filter(|s| defs.syms.contains(s.as_str()))
                    .cloned()
                    .collect();
                if !hits.is_empty() {
                    for h in &hits {
                        sym_matched.insert(h.clone());
                    }
                    add_import_ref(&mut out.refs, f.clone(), false, hits);
                }
            }
        }
        if sym_matched.len() < syms.len() {
            for f in pkg_files {
                add_import_ref(&mut out.refs, f, true, []);
            }
        }
    }
}

pub(super) fn collect_local_imports<FBase: Fn(&str) -> Option<String>>(
    test_path: &str,
    test_content: &str,
    base_repo_files: &[String],
    prod_files: &[String],
    read_base: &FBase,
) -> CollectedLocalImports {
    let mut out = CollectedLocalImports::default();
    let ext = Path::new(test_path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let Some(lang) = detect_language_for_ext(ext) else {
        return out;
    };
    let Some((ts_lang, grammar_tag)) = select_ts_language(test_path, lang) else {
        return out;
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(test_content, None)).flatten() else {
        return out;
    };
    let src = test_content.as_bytes();
    let root = tree.root_node();

    match grammar_tag {
        "python" => collect_python_local_imports(root, src, test_path, prod_files, &mut out),
        "typescript" | "tsx" | "javascript" => {
            collect_js_ts_local_imports(root, src, test_path, prod_files, &mut out)
        }
        "rust" => collect_rust_local_imports(
            root,
            src,
            test_path,
            base_repo_files,
            prod_files,
            read_base,
            &mut out,
        ),
        "go" => collect_go_local_imports(root, src, test_path, prod_files, read_base, &mut out),
        _ => {}
    }
    out
}
