use crate::foundation::ts_lang::{node_text, select_ts_language, with_ts_parser};
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Debug, Default)]
pub(super) struct ModuleSymbols {
    pub syms: HashSet<String>,
    /// True when the module contains a wildcard or opaque dynamic re-export (`export * from`,
    /// `module.exports = expr`, `pub use ...::*`, etc.) so `head` cannot prove symbol deletion.
    pub has_opaque_reexport: bool,
}

pub(super) fn flatten_rust_use_tree(
    node: Node<'_>,
    src: &[u8],
    prefix: &[String],
    out: &mut Vec<Vec<String>>,
) {
    match node.kind() {
        "identifier" | "crate" | "self" | "super" => {
            let mut p = prefix.to_vec();
            p.push(node_text(node, src).trim().to_string());
            out.push(p);
        }
        "scoped_identifier" => {
            let mut p = prefix.to_vec();
            for seg in node_text(node, src)
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                p.push(seg.to_string());
            }
            out.push(p);
        }
        "use_as_clause" => {
            if let Some(path) = node.child_by_field_name("path") {
                flatten_rust_use_tree(path, src, prefix, out);
            }
        }
        "use_wildcard" => {
            let mut p = prefix.to_vec();
            let raw = node_text(node, src).trim();
            if let Some(lhs) = raw.strip_suffix("::*") {
                for seg in lhs.split("::").map(str::trim).filter(|s| !s.is_empty()) {
                    p.push(seg.to_string());
                }
            }
            p.push("*".to_string());
            out.push(p);
        }
        "scoped_use_list" => {
            let mut next_prefix = prefix.to_vec();
            if let Some(path) = node.child_by_field_name("path") {
                for seg in node_text(path, src)
                    .split("::")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    next_prefix.push(seg.to_string());
                }
            }
            if let Some(list) = node.child_by_field_name("list") {
                flatten_rust_use_tree(list, src, &next_prefix, out);
            }
        }
        "use_list" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                flatten_rust_use_tree(ch, src, prefix, out);
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                flatten_rust_use_tree(ch, src, prefix, out);
            }
        }
    }
}

/// Collects externally visible names introduced by a `pub use ...` tree (honoring `as alias`
/// and flagging `*` wildcard re-exports).
fn collect_rust_reexport_names(
    node: Node<'_>,
    src: &[u8],
    syms: &mut HashSet<String>,
    has_wildcard: &mut bool,
) {
    match node.kind() {
        "identifier" => {
            let nm = node_text(node, src).trim();
            if !nm.is_empty() && nm != "self" {
                syms.insert(nm.to_string());
            }
        }
        "scoped_identifier" => {
            if let Some(nm) = node_text(node, src).trim().rsplit("::").next() {
                let nm = nm.trim();
                if !nm.is_empty() && nm != "self" {
                    syms.insert(nm.to_string());
                }
            }
        }
        "use_as_clause" => {
            if let Some(alias) = node
                .child_by_field_name("alias")
                .or_else(|| node.child_by_field_name("path"))
            {
                let nm = node_text(alias, src).trim();
                if !nm.is_empty() && nm != "_" {
                    syms.insert(nm.to_string());
                }
            }
        }
        "use_wildcard" => {
            *has_wildcard = true;
        }
        "scoped_use_list" => {
            if let Some(list) = node.child_by_field_name("list") {
                collect_rust_reexport_names(list, src, syms, has_wildcard);
            }
        }
        "use_list" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_rust_reexport_names(ch, src, syms, has_wildcard);
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_rust_reexport_names(ch, src, syms, has_wildcard);
            }
        }
    }
}

/// Symmetric fail-closed Core-4 AST defined-symbol collector.
/// Returns `None` if parsing fails OR `root.has_error()` is true (never treats syntax-broken
/// files as having deleted symbols!).
pub(super) fn collect_defined_symbols_core4(
    content: &str,
    rel_path: &str,
    lang: &str,
) -> Option<ModuleSymbols> {
    let (ts_lang, grammar_tag) = select_ts_language(rel_path, lang)?;
    let tree = with_ts_parser(&ts_lang, |p| p.parse(content, None)).flatten()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let src = content.as_bytes();
    let mut out = ModuleSymbols::default();

    match grammar_tag {
        "python" => collect_py_defined_symbols(root, src, &mut out),
        "typescript" | "tsx" | "javascript" => collect_js_ts_defined_symbols(root, src, &mut out),
        "rust" => collect_rust_defined_symbols(root, src, &mut out),
        "go" => collect_go_defined_symbols(root, src, &mut out),
        _ => return None,
    }
    Some(out)
}

fn collect_py_defined_symbols(container: Node<'_>, src: &[u8], out: &mut ModuleSymbols) {
    let mut c = container.walk();
    for ch in container.named_children(&mut c) {
        let stmt = if ch.kind() == "decorated_definition" {
            ch.child_by_field_name("definition").unwrap_or(ch)
        } else {
            ch
        };
        match stmt.kind() {
            "function_definition" | "class_definition" => {
                if let Some(n) = stmt.child_by_field_name("name") {
                    out.syms.insert(node_text(n, src).trim().to_string());
                }
            }
            "expression_statement" => {
                if let Some(expr) = stmt.named_children(&mut stmt.walk()).next()
                    && expr.kind() == "assignment"
                    && let Some(lhs) = expr.child_by_field_name("left")
                {
                    if lhs.kind() == "identifier" {
                        out.syms.insert(node_text(lhs, src).trim().to_string());
                    } else if matches!(lhs.kind(), "pattern_list" | "tuple_pattern") {
                        let mut pc = lhs.walk();
                        for pch in lhs.named_children(&mut pc) {
                            if pch.kind() == "identifier" {
                                out.syms.insert(node_text(pch, src).trim().to_string());
                            }
                        }
                    }
                }
            }
            "import_from_statement" => {
                let mut ic = stmt.walk();
                let mut skipped_mod = false;
                for ich in stmt.named_children(&mut ic) {
                    if !skipped_mod && matches!(ich.kind(), "dotted_name" | "relative_import") {
                        skipped_mod = true;
                        continue;
                    }
                    if ich.kind() == "wildcard_import" {
                        out.has_opaque_reexport = true;
                    } else if ich.kind() == "dotted_name" {
                        out.syms.insert(node_text(ich, src).trim().to_string());
                    } else if ich.kind() == "aliased_import"
                        && let Some(alias) = ich
                            .child_by_field_name("alias")
                            .or_else(|| ich.child_by_field_name("name"))
                    {
                        out.syms.insert(node_text(alias, src).trim().to_string());
                    }
                }
            }
            // Recursively inspect module-scope control-flow blocks (`if True: def f(): ...`),
            // never entering function/class bodies.
            "if_statement"
            | "elif_clause"
            | "else_clause"
            | "try_statement"
            | "except_clause"
            | "finally_clause"
            | "with_statement"
            | "match_statement"
            | "case_clause"
            | "block" => {
                collect_py_defined_symbols(stmt, src, out);
            }
            _ => {}
        }
    }
}

fn collect_js_ts_pattern_names(pattern: Node<'_>, src: &[u8], syms: &mut HashSet<String>) {
    match pattern.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            let nm = node_text(pattern, src).trim();
            if !nm.is_empty() {
                syms.insert(nm.to_string());
            }
        }
        "pair_pattern" => {
            if let Some(val) = pattern.child_by_field_name("value") {
                collect_js_ts_pattern_names(val, src, syms);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(lhs) = pattern.child_by_field_name("left") {
                collect_js_ts_pattern_names(lhs, src, syms);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            let mut c = pattern.walk();
            for ch in pattern.named_children(&mut c) {
                collect_js_ts_pattern_names(ch, src, syms);
            }
        }
        _ => {}
    }
}

fn collect_js_ts_defined_symbols(root: Node<'_>, src: &[u8], out: &mut ModuleSymbols) {
    fn visit(node: Node<'_>, src: &[u8], out: &mut ModuleSymbols) {
        match node.kind() {
            "export_statement" => {
                let raw = node_text(node, src).trim_start();
                if raw.starts_with("export *") {
                    out.has_opaque_reexport = true;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "export_clause" {
                        let mut ec = ch.walk();
                        for ech in ch.named_children(&mut ec) {
                            if ech.kind() == "export_specifier"
                                && let Some(nm) = ech
                                    .child_by_field_name("alias")
                                    .or_else(|| ech.child_by_field_name("name"))
                            {
                                out.syms.insert(node_text(nm, src).trim().to_string());
                            }
                        }
                    } else if ch.kind() == "namespace_export" {
                        let mut nc = ch.walk();
                        for nch in ch.named_children(&mut nc) {
                            if nch.kind() == "identifier" {
                                out.syms.insert(node_text(nch, src).trim().to_string());
                            }
                        }
                    } else {
                        visit(ch, src, out);
                    }
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration" => {
                if let Some(n) = node.child_by_field_name("name") {
                    out.syms.insert(node_text(n, src).trim().to_string());
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "variable_declarator"
                        && let Some(n) = ch.child_by_field_name("name")
                    {
                        collect_js_ts_pattern_names(n, src, &mut out.syms);
                    }
                }
            }
            "expression_statement" => {
                // Handle CommonJS `exports.foo = ...`, `module.exports.foo = ...`,
                // `module.exports = { a, b: fn }`, and fail-closed on dynamic `module.exports = expr`.
                if let Some(expr) = node.named_children(&mut node.walk()).next()
                    && expr.kind() == "assignment_expression"
                    && let Some(lhs) = expr.child_by_field_name("left")
                    && lhs.kind() == "member_expression"
                {
                    let lhs_txt = node_text(lhs, src).trim();
                    if lhs_txt == "module.exports" {
                        if let Some(rhs) = expr.child_by_field_name("right") {
                            if rhs.kind() == "object" {
                                let mut oc = rhs.walk();
                                for och in rhs.named_children(&mut oc) {
                                    match och.kind() {
                                        "shorthand_property_identifier" => {
                                            out.syms.insert(node_text(och, src).trim().to_string());
                                        }
                                        "pair" => {
                                            if let Some(key) = och.child_by_field_name("key") {
                                                let k = node_text(key, src)
                                                    .trim()
                                                    .trim_matches(['"', '\'']);
                                                if !k.is_empty() {
                                                    out.syms.insert(k.to_string());
                                                }
                                            }
                                        }
                                        "spread_element" => out.has_opaque_reexport = true,
                                        _ => {}
                                    }
                                }
                            } else {
                                out.has_opaque_reexport = true;
                            }
                        }
                    } else if let Some(obj) = lhs.child_by_field_name("object")
                        && matches!(node_text(obj, src).trim(), "exports" | "module.exports")
                        && let Some(prop) = lhs.child_by_field_name("property")
                    {
                        out.syms.insert(node_text(prop, src).trim().to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let mut c = root.walk();
    for ch in root.named_children(&mut c) {
        visit(ch, src, out);
    }
}

fn is_rust_cfg_test_item(node: Node<'_>, src: &[u8]) -> bool {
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

fn collect_rust_defined_symbols(root: Node<'_>, src: &[u8], out: &mut ModuleSymbols) {
    let mut c = root.walk();
    for ch in root.named_children(&mut c) {
        if is_rust_cfg_test_item(ch, src) {
            continue;
        }
        match ch.kind() {
            "function_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_item"
            | "const_item"
            | "static_item"
            | "macro_definition"
            | "mod_item" => {
                if let Some(n) = ch.child_by_field_name("name") {
                    out.syms.insert(node_text(n, src).trim().to_string());
                }
            }
            "use_declaration" => {
                if node_text(ch, src).trim_start().starts_with("pub")
                    && let Some(arg) = ch.child_by_field_name("argument")
                {
                    collect_rust_reexport_names(
                        arg,
                        src,
                        &mut out.syms,
                        &mut out.has_opaque_reexport,
                    );
                }
            }
            "macro_invocation" => {
                // Top-level macro invocation may generate arbitrary items at `head`.
                out.has_opaque_reexport = true;
            }
            _ => {}
        }
    }
}

/// Checks whether any surviving or newly added non-test `*.go` file in `pkg_dir` at `head`
/// still defines any symbol in `syms` (closes Go same-package file-move co-deletion bypass).
pub(super) fn go_symbol_survives_in_pkg_files<FHead: Fn(&str) -> Option<String>>(
    head_go_files: &HashSet<String>,
    syms: &HashSet<String>,
    read_head: &FHead,
) -> bool {
    for gf in head_go_files {
        let Some(head_c) = read_head(gf) else {
            return true;
        };
        let Some(head_m) = collect_defined_symbols_core4(&head_c, gf, "go") else {
            return true;
        };
        if syms.iter().any(|s| head_m.syms.contains(s)) {
            return true;
        }
    }
    false
}

/// Collects package-level Go declarations (functions, types, consts, vars) — intentionally
/// excluding `method_declaration` so receiver methods like `Close`/`String` never collide with
/// bare white-box identifiers in sibling `*_test.go` files.
fn collect_go_defined_symbols(root: Node<'_>, src: &[u8], out: &mut ModuleSymbols) {
    let mut c = root.walk();
    for ch in root.named_children(&mut c) {
        match ch.kind() {
            "function_declaration" => {
                if let Some(n) = ch.child_by_field_name("name") {
                    out.syms.insert(node_text(n, src).trim().to_string());
                }
            }
            "type_declaration" => {
                let mut tc = ch.walk();
                for tch in ch.named_children(&mut tc) {
                    if tch.kind() == "type_spec"
                        && let Some(n) = tch.child_by_field_name("name")
                    {
                        out.syms.insert(node_text(n, src).trim().to_string());
                    }
                }
            }
            "const_declaration" | "var_declaration" => {
                let mut vc = ch.walk();
                for vch in ch.named_children(&mut vc) {
                    if matches!(vch.kind(), "const_spec" | "var_spec")
                        && let Some(n) = vch.child_by_field_name("name")
                    {
                        out.syms.insert(node_text(n, src).trim().to_string());
                    }
                }
            }
            _ => {}
        }
    }
}
