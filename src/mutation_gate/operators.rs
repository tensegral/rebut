use crate::models::MutantSpec;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Debug, Clone)]
struct AstCandidate {
    /// Google TSE'21 productivity order:
    /// 1 = ROR, 2 = LCR, 3 = SBR/SDL, 4 = Return/Chain, 5 = AOR, 6 = UOI
    group_priority: u8,
    line: usize,
    start_byte: usize,
    end_byte: usize,
    replacement: String,
    desc: String,
    persona: &'static str,
}

fn infer_language_tag(source_code: &str, rel_path: Option<&str>, lang: Option<&str>) -> &'static str {
    if let Some((_, tag)) =
        crate::ts_parser::select_ts_language(rel_path.unwrap_or(""), lang.unwrap_or(""))
    {
        return tag;
    }
    let s = source_code;
    if s.contains("def ") && !s.contains("function ") && !s.contains("fn ") {
        return "python";
    }
    if s.contains("pub fn ") || s.contains("fn ") || s.contains("let mut ") || s.contains("impl ") {
        return "rust";
    }
    if s.contains("package ") && s.contains("func ") {
        return "go";
    }
    if s.contains("namespace ") || s.contains("public bool ") || s.contains("#region") {
        return "csharp";
    }
    if s.contains("public class ") && !s.contains("namespace ") {
        return "java";
    }
    if s.contains("export function ")
        || s.contains("export const ")
        || s.contains(": number")
        || s.contains(": string")
        || s.contains(": boolean")
    {
        return "typescript";
    }
    if s.contains("function ") || s.contains("const ") || s.contains("=>") {
        return "javascript";
    }
    if s.contains("#include") || s.contains("std::") || s.contains("size_t ") {
        return "cpp";
    }
    if crate::ast_graph::is_brace_language_source(s) {
        "cpp"
    } else {
        "python"
    }
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn needs_boundary_space(left: u8, right: u8) -> bool {
    if is_ident_byte(left) && is_ident_byte(right) {
        return true;
    }
    matches!(
        (left, right),
        (b'+', b'+')
            | (b'-', b'-')
            | (b'+', b'-')
            | (b'-', b'+')
            | (b'*', b'*')
            | (b'/', b'*')
            | (b'/', b'/')
            | (b'<', b'<')
            | (b'>', b'>')
            | (b'<', b'=')
            | (b'>', b'=')
            | (b'=', b'=')
            | (b'!', b'=')
            | (b'&', b'&')
            | (b'|', b'|')
    )
}

/// Applies a byte-range replacement to `src` while guarding against accidental digraph/token
/// merging (e.g. `a + -b` -> `a--b`, `a * *p` -> `a**p`, `x / *p` -> `x/*p`, `returnNone`).
fn apply_guarded_replacement(
    src: &str,
    start_byte: usize,
    end_byte: usize,
    replacement: &str,
) -> Option<String> {
    if start_byte > end_byte
        || end_byte > src.len()
        || !src.is_char_boundary(start_byte)
        || !src.is_char_boundary(end_byte)
    {
        return None;
    }
    let rep_bytes = replacement.as_bytes();
    let mut padded = String::with_capacity(replacement.len() + 2);
    if let Some(&first_rep) = rep_bytes.first()
        && start_byte > 0
        && let Some(&prev_b) = src.as_bytes().get(start_byte - 1)
        && needs_boundary_space(prev_b, first_rep)
    {
        padded.push(' ');
    }
    padded.push_str(replacement);
    if let Some(&last_rep) = rep_bytes.last()
        && let Some(&next_b) = src.as_bytes().get(end_byte)
        && needs_boundary_space(last_rep, next_b)
    {
        padded.push(' ');
    }

    let mut out = String::with_capacity(src.len() + padded.len());
    out.push_str(&src[..start_byte]);
    out.push_str(&padded);
    out.push_str(&src[end_byte..]);
    Some(out)
}

fn line_slice_for_byte(src: &str, byte_idx: usize) -> &str {
    let clamped = byte_idx.min(src.len());
    let start = src[..clamped].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = src[clamped..]
        .find('\n')
        .map(|i| clamped + i)
        .unwrap_or(src.len());
    src.get(start..end).unwrap_or("").trim_end_matches('\r')
}

// ============================================================================
// 2-Pass Arid-Node Filter (Google TSE'21 Eq. 1: Top-Down + Bottom-Up)
// ============================================================================

fn is_arid_callee_name(callee_raw: &str) -> bool {
    let c = callee_raw.trim();
    if c.is_empty() {
        return false;
    }
    let short = c
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(c)
        .trim_end_matches('!');
    let lower_full = c.to_ascii_lowercase();
    let lower_short = short.to_ascii_lowercase();

    // Logging / printing / debugging
    if matches!(
        lower_short.as_str(),
        "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "dbg"
            | "printf"
            | "fprintf"
            | "sprintf"
            | "snprintf"
            | "puts"
            | "fputs"
            | "putchar"
            | "super"
            | "with_capacity"
            | "reserve"
            | "reserve_exact"
            | "shrink_to_fit"
    ) {
        return true;
    }
    if lower_full.starts_with("tracing::")
        || lower_full.starts_with("log::")
        || lower_full.starts_with("console.")
        || lower_full.starts_with("logging.")
        || lower_full.starts_with("logger.")
        || lower_full.starts_with("log.")
        || lower_full.starts_with("fmt.print")
        || lower_full.starts_with("fmt.fprint")
        || lower_full.starts_with("system.out.")
        || lower_full.starts_with("system.err.")
        || lower_full.starts_with("console.write")
        || lower_full.starts_with("debug.write")
        || lower_full.starts_with("debug.assert")
        || lower_full.starts_with("trace.write")
        || lower_full.starts_with("super.")
    {
        return true;
    }
    // Assertions
    if lower_short.starts_with("assert")
        || lower_short.starts_with("debug_assert")
        || lower_short == "static_assert"
        || lower_full.starts_with("assert.")
    {
        return true;
    }
    false
}

fn is_rust_const_fn_node(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "function_item" {
        return false;
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "function_modifiers"
            && node_text(ch, src).split_whitespace().any(|w| w == "const")
        {
            return true;
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        let hdr = src.get(node.start_byte()..body.start_byte()).unwrap_or("");
        if let Some(p) = hdr.find("fn ")
            && hdr[..p].split_whitespace().any(|w| w == "const")
        {
            return true;
        }
    }
    false
}

fn is_rust_impl_default(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "impl_item" {
        return false;
    }
    if let Some(tr) = node.child_by_field_name("trait") {
        let t = node_text(tr, src).trim();
        return t == "Default" || t.ends_with("::Default");
    }
    false
}

fn has_preceding_cfg_test_attr(node: Node<'_>, src: &str) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = node_text(sib, src);
            if txt.contains("cfg(test)")
                || (txt.contains("cfg(") && txt.contains("test"))
                || txt.contains("#[test]")
            {
                return true;
            }
            prev = sib.prev_sibling();
        } else if sib.kind().contains("comment") {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn is_python_docstring_expr(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "expression_statement" {
        return false;
    }
    if let Some(ch) = node.named_child(0)
        && ch.kind() == "string"
    {
        return true;
    }
    let t = node_text(node, src).trim_start();
    t.starts_with("\"\"\"") || t.starts_with("'''")
}

fn mark_subtree_arid(node: Node<'_>, arid: &mut HashSet<usize>) {
    arid.insert(node.id());
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        mark_subtree_arid(ch, arid);
    }
}

/// Pass 1 (Top-Down) + Pass 2 (Bottom-Up Eq. 1) arid-node identification.
fn build_arid_node_set(root: Node<'_>, src: &str, tag: &str) -> HashSet<usize> {
    let mut arid = HashSet::new();

    fn pass1_top_down(node: Node<'_>, src: &str, tag: &str, arid: &mut HashSet<usize>) {
        let k = node.kind();

        // 1. Comments, strings, attributes, decorators, imports, macros, preprocessor directives
        if k.contains("comment")
            || matches!(
                k,
                "string"
                    | "string_literal"
                    | "raw_string_literal"
                    | "template_string"
                    | "interpreted_string_literal"
                    | "raw_string_literal_content"
                    | "char_literal"
                    | "attribute_item"
                    | "inner_attribute_item"
                    | "decorator"
                    | "annotation"
                    | "marker_annotation"
                    | "attribute_list"
                    | "import_statement"
                    | "import_from_statement"
                    | "import_declaration"
                    | "use_declaration"
                    | "using_directive"
                    | "package_clause"
                    | "package_declaration"
                    | "preproc_include"
                    | "preproc_def"
                    | "preproc_function_def"
                    | "region_directive"
                    | "endregion_directive"
                    | "macro_definition"
                    | "unsafe_block"
                    | "assert_statement"
            )
        {
            mark_subtree_arid(node, arid);
            return;
        }

        // 2. Rust `const fn`, `impl Default`, and `#[cfg(test)]` items (NOTE: `fn new` is KEPT mutatable!)
        if tag == "rust"
            && (is_rust_const_fn_node(node, src)
                || is_rust_impl_default(node, src)
                || (matches!(k, "mod_item" | "function_item" | "impl_item")
                    && has_preceding_cfg_test_attr(node, src)))
        {
            mark_subtree_arid(node, arid);
            return;
        }

        // 3. Python docstrings
        if tag == "python" && is_python_docstring_expr(node, src) {
            mark_subtree_arid(node, arid);
            return;
        }

        // 4. Function/method/lambda signature headers (everything except `body`)
        if matches!(
            k,
            "function_definition"
                | "function_item"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_declaration"
                | "method_definition"
                | "constructor_declaration"
                | "local_function_statement"
                | "arrow_function"
                | "function_expression"
                | "lambda_expression"
                | "closure_expression"
        ) && let Some(body) = node.child_by_field_name("body")
        {
            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                if ch.id() == body.id() {
                    pass1_top_down(ch, src, tag, arid);
                } else {
                    mark_subtree_arid(ch, arid);
                }
            }
            return;
        }

        // 5. Type annotations, generics, match patterns, switch case labels
        if k == "match_pattern" {
            let cond_id = node.child_by_field_name("condition").map(|c| c.id());
            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                if Some(ch.id()) == cond_id {
                    pass1_top_down(ch, src, tag, arid);
                } else {
                    mark_subtree_arid(ch, arid);
                }
            }
            return;
        }
        if k == "match_arm"
            && let Some(pat) = node.child_by_field_name("pattern")
        {
            if pat.kind() == "match_pattern" {
                pass1_top_down(pat, src, tag, arid);
            } else {
                mark_subtree_arid(pat, arid);
            }
        }
        if matches!(
            k,
            "type_arguments"
                | "type_parameters"
                | "type_annotation"
                | "type_identifier"
                | "generic_type"
                | "case_pattern"
                | "pattern"
                | "switch_label"
                | "case_switch_label"
                | "case_pattern_switch_label"
                | "explicit_constructor_invocation"
        ) {
            mark_subtree_arid(node, arid);
            return;
        }
        if matches!(k, "switch_case" | "case_statement" | "expression_case")
            && let Some(val) = node.child_by_field_name("value")
        {
            mark_subtree_arid(val, arid);
        }
        for field in ["type", "return_type", "result"] {
            if let Some(ty) = node.child_by_field_name(field) {
                mark_subtree_arid(ty, arid);
            }
        }

        // 6. `for`-header step/update clause (never mutate `i++` / `i += 1` inside for-loop step)
        if matches!(k, "for_statement" | "for_clause") {
            if let Some(upd) = node.child_by_field_name("update") {
                mark_subtree_arid(upd, arid);
            }
            if let Some(inc) = node.child_by_field_name("increment") {
                mark_subtree_arid(inc, arid);
            }
        }

        // 7. Arid call / macro invocations (logging, print, tracing, assert*, with_capacity, reserve, super())
        if matches!(
            k,
            "call"
                | "call_expression"
                | "macro_invocation"
                | "method_invocation"
                | "invocation_expression"
        ) {
            let callee = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("macro"))
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| node.named_child(0));
            if let Some(c_node) = callee {
                let mut callee_str = node_text(c_node, src).trim().to_string();
                if k == "method_invocation"
                    && let Some(obj) = node.child_by_field_name("object")
                {
                    callee_str = format!("{}.{}", node_text(obj, src).trim(), callee_str);
                }
                if is_arid_callee_name(&callee_str) {
                    mark_subtree_arid(node, arid);
                    return;
                }
            }
        }

        // 8. C++ stream expressions (`cout << ...`, `cerr << ...`)
        if matches!(tag, "c" | "cpp") && k == "binary_expression" {
            let txt = node_text(node, src);
            if txt.contains("cout")
                || txt.contains("cerr")
                || txt.contains("clog")
                || txt.contains("cin")
            {
                mark_subtree_arid(node, arid);
                return;
            }
        }

        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if !arid.contains(&ch.id()) {
                pass1_top_down(ch, src, tag, arid);
            }
        }
    }

    fn pass2_bottom_up(node: Node<'_>, arid: &mut HashSet<usize>) -> bool {
        if arid.contains(&node.id()) {
            return true;
        }
        let mut cursor = node.walk();
        let named: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        if named.is_empty() {
            return false;
        }
        let mut all_children_arid = true;
        for ch in &named {
            if !pass2_bottom_up(*ch, arid) {
                all_children_arid = false;
            }
        }
        if all_children_arid
            && matches!(
                node.kind(),
                "expression_statement"
                    | "block"
                    | "statement_block"
                    | "compound_statement"
                    | "if_statement"
                    | "if_expression"
                    | "else_clause"
                    | "parenthesized_expression"
            )
        {
            arid.insert(node.id());
            return true;
        }
        false
    }

    pass1_top_down(root, src, tag, &mut arid);
    pass2_bottom_up(root, &mut arid);
    arid
}

// ============================================================================
// Go 15-Line Unused-Variable & Unused-Import Safety Filter (No `_ = v1, v2`!)
// ============================================================================

struct GoScopeStats {
    file_pkg_refs: HashMap<String, usize>,
    fn_local_decls: HashSet<String>,
    fn_ident_refs: HashMap<String, usize>,
}

fn collect_go_ident_counts(node: Node<'_>, src: &str, counts: &mut HashMap<String, usize>) {
    if node.kind() == "identifier" {
        let name = node_text(node, src);
        if !name.is_empty() && name != "_" {
            *counts.entry(name.to_string()).or_insert(0) += 1;
        }
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_go_ident_counts(ch, src, counts);
    }
}

fn collect_go_local_decls(node: Node<'_>, src: &str, decls: &mut HashSet<String>) {
    match node.kind() {
        "short_var_declaration" => {
            if let Some(lhs) = node.child_by_field_name("left") {
                let mut cur = lhs.walk();
                for ch in lhs.named_children(&mut cur) {
                    if ch.kind() == "identifier" {
                        let n = node_text(ch, src);
                        if n != "_" {
                            decls.insert(n.to_string());
                        }
                    }
                }
            }
        }
        "var_spec" => {
            if let Some(name) = node.child_by_field_name("name") {
                let n = node_text(name, src);
                if n != "_" {
                    decls.insert(n.to_string());
                }
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_go_local_decls(ch, src, decls);
    }
}

fn collect_go_pkg_refs(node: Node<'_>, src: &str, counts: &mut HashMap<String, usize>) {
    if node.kind() == "selector_expression"
        && let Some(op) = node.child_by_field_name("operand")
        && op.kind() == "identifier"
    {
        *counts.entry(node_text(op, src).to_string()).or_insert(0) += 1;
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_go_pkg_refs(ch, src, counts);
    }
}

fn build_go_scope_stats(root: Node<'_>, fn_node: Option<Node<'_>>, src: &str) -> GoScopeStats {
    let mut file_pkg_refs = HashMap::new();
    collect_go_pkg_refs(root, src, &mut file_pkg_refs);
    let mut fn_local_decls = HashSet::new();
    let mut fn_ident_refs = HashMap::new();
    if let Some(f) = fn_node
        && let Some(body) = f.child_by_field_name("body")
    {
        collect_go_local_decls(body, src, &mut fn_local_decls);
        collect_go_ident_counts(body, src, &mut fn_ident_refs);
    }
    GoScopeStats {
        file_pkg_refs,
        fn_local_decls,
        fn_ident_refs,
    }
}

fn go_deletion_is_safe(stmt: Node<'_>, src: &str, stats: &GoScopeStats) -> bool {
    let mut stmt_idents = HashMap::new();
    collect_go_ident_counts(stmt, src, &mut stmt_idents);
    for (ident, used_here) in &stmt_idents {
        if stats.fn_local_decls.contains(ident) {
            let total = stats.fn_ident_refs.get(ident).copied().unwrap_or(0);
            // Total includes the declaration itself; deleting must leave >= 2 (decl + >=1 remaining use).
            if total.saturating_sub(*used_here) < 2 {
                return false;
            }
        }
    }
    let mut stmt_pkgs = HashMap::new();
    collect_go_pkg_refs(stmt, src, &mut stmt_pkgs);
    for (pkg, used_here) in &stmt_pkgs {
        let total = stats.file_pkg_refs.get(pkg).copied().unwrap_or(0);
        if total.saturating_sub(*used_here) < 1 {
            return false;
        }
    }
    true
}

// ============================================================================
// AST Helpers for Compile-Safety Guards
// ============================================================================

fn enclosing_fn_name<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind(),
            "function_definition"
                | "function_item"
                | "function_declaration"
                | "method_declaration"
                | "method_definition"
        ) && let Some(name) = p.child_by_field_name("name")
        {
            return Some(node_text(name, src).trim());
        }
        cur = p.parent();
    }
    None
}

fn enclosing_fn_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = Some(node);
    while let Some(p) = cur {
        if matches!(
            p.kind(),
            "function_definition"
                | "function_item"
                | "function_declaration"
                | "method_declaration"
                | "method_definition"
        ) {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn is_stream_shift_expr(node: Node<'_>, src: &str) -> bool {
    // Standalone statement `out << acc;` / `input_stream >> acc;` / `a >> b` is never a value shift
    let mut cur = Some(node);
    while let Some(n) = cur {
        let k = n.kind();
        if k == "expression_statement" {
            return true;
        }
        if !matches!(k, "binary_expression" | "binary_operator") {
            break;
        }
        cur = n.parent();
    }
    let txt = node_text(node, src);
    for kw in [
        "cout",
        "cerr",
        "clog",
        "cin",
        "endl",
        "flush",
        "ostream",
        "istream",
        "stringstream",
    ] {
        if txt.contains(kw) {
            return true;
        }
    }
    false
}

fn is_minmax_ternary_condition(cmp_node: Node<'_>, src: &str) -> bool {
    let mut cur = cmp_node.parent();
    while let Some(p) = cur {
        if matches!(p.kind(), "parenthesized_expression") {
            cur = p.parent();
            continue;
        }
        if matches!(p.kind(), "ternary_expression" | "conditional_expression") {
            let lhs = cmp_node
                .child_by_field_name("left")
                .or_else(|| cmp_node.named_child(0))
                .map(|n| node_text(n, src).trim());
            let rhs = cmp_node
                .child_by_field_name("right")
                .or_else(|| cmp_node.named_child(1))
                .map(|n| node_text(n, src).trim());
            let (branch_a, branch_b) = if p.kind() == "conditional_expression"
                && p.child_by_field_name("consequence").is_none()
            {
                (
                    p.named_child(0).map(|n| node_text(n, src).trim()),
                    p.named_child(2).map(|n| node_text(n, src).trim()),
                )
            } else {
                (
                    p.child_by_field_name("consequence")
                        .or_else(|| p.named_child(1))
                        .map(|n| node_text(n, src).trim()),
                    p.child_by_field_name("alternative")
                        .or_else(|| p.named_child(2))
                        .map(|n| node_text(n, src).trim()),
                )
            };
            if let (Some(l), Some(r), Some(a), Some(b)) = (lhs, rhs, branch_a, branch_b) {
                return (a == l && b == r) || (a == r && b == l);
            }
        }
        break;
    }
    false
}

fn is_zero_product_clamp_lte(cmp_node: Node<'_>, src: &str) -> bool {
    let Some(lhs) = cmp_node
        .child_by_field_name("left")
        .or_else(|| cmp_node.named_child(0))
    else {
        return false;
    };
    let Some(rhs) = cmp_node
        .child_by_field_name("right")
        .or_else(|| cmp_node.named_child(1))
    else {
        return false;
    };
    if node_text(rhs, src).trim() != "0" {
        return false;
    }
    let var_name = node_text(lhs, src).trim();
    if var_name.is_empty()
        || !var_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let mut cur = cmp_node.parent();
    while let Some(p) = cur {
        if matches!(p.kind(), "parenthesized_expression" | "condition_clause") {
            cur = p.parent();
            continue;
        }
        if matches!(p.kind(), "if_statement" | "if_expression") {
            let body = p
                .child_by_field_name("consequence")
                .or_else(|| p.child_by_field_name("body"));
            let returns_zero = body.is_some_and(|b| {
                let compact: String = node_text(b, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                compact == "return0" || compact == "{return0;}" || compact == "return0;"
            });
            if !returns_zero {
                return false;
            }
            if let Some(next_stmt) = p.next_named_sibling() {
                let nt = node_text(next_stmt, src).trim();
                let compact: String = nt.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.starts_with("return")
                    && !compact.contains('+')
                    && !compact.contains('-')
                    && (compact.contains(&format!("{}*", var_name))
                        || compact.contains(&format!("{}/", var_name)))
                {
                    return true;
                }
            }
        }
        break;
    }
    false
}

fn python_enclosing_fn_allows_none_return(node: Node<'_>, src: &str) -> bool {
    let Some(fn_node) = enclosing_fn_node(node) else {
        return false;
    };
    let Some(ret_ty) = fn_node.child_by_field_name("return_type") else {
        return true;
    };
    let rt = node_text(ret_ty, src);
    rt.contains("None") || rt.contains("Optional") || rt.contains("Any")
}

fn is_numeric_val(node: Node<'_>, src: &str, vals: &[&str]) -> bool {
    let t = node_text(node, src).trim();
    vals.contains(&t)
}

fn is_string_literal_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "template_string"
            | "interpreted_string_literal"
            | "verbatim_string_literal"
            | "interpolated_string_expression"
            | "char_literal"
    )
}

fn subtree_contains_kind(node: Node<'_>, kinds: &[&str]) -> bool {
    if kinds.contains(&node.kind()) {
        return true;
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if subtree_contains_kind(ch, kinds) {
            return true;
        }
    }
    false
}

fn is_ts_narrowing_condition(cond_text: &str) -> bool {
    let t = cond_text.trim();
    let inner = t
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(t)
        .trim();
    // Type guards, nullish checks, or bare/negated identifier truthiness narrowing (`if (!x)`, `if (x)`)
    if inner.contains("null")
        || inner.contains("undefined")
        || inner.contains("typeof ")
        || inner.contains("typeof(")
        || inner.contains(" instanceof ")
        || inner.contains(" in ")
        || inner.starts_with("Array.isArray(")
    {
        return true;
    }
    let bare = inner.strip_prefix('!').unwrap_or(inner).trim();
    !bare.is_empty()
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn is_lhs_null_or_guard(lhs_node: Node<'_>, src: &str) -> bool {
    let t = node_text(lhs_node, src);
    t.contains("None")
        || t.contains("null")
        || t.contains("undefined")
        || t.contains("nil")
        || t.contains("typeof")
        || t.contains("instanceof")
        || t.contains(":=")
        || t.contains(".is_some()")
        || t.contains(".is_ok()")
        || t.contains("len(")
        || t.contains(".len()")
}

fn is_len_tautology_cond(cond_text: &str) -> (bool, bool) {
    // Returns (is_len_gte_zero, is_len_lt_zero)
    let compact: String = cond_text.chars().filter(|c| !c.is_whitespace()).collect();
    let has_len = compact.contains("len(") || compact.contains(".len()");
    if !has_len {
        return (false, false);
    }
    (compact.ends_with(">=0"), compact.ends_with("<0"))
}

fn is_rust_unsigned_len_expr(node: Node<'_>, src: &str) -> bool {
    let t = node_text(node, src).trim();
    t.ends_with(".len()") || t.ends_with(".count()")
}

fn block_has_early_exit(body: Node<'_>, src: &str) -> bool {
    let k = body.kind();
    if matches!(
        k,
        "return_statement"
            | "return_expression"
            | "raise_statement"
            | "throw_statement"
            | "break_statement"
            | "break_expression"
            | "continue_statement"
            | "continue_expression"
    ) {
        return true;
    }
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        if matches!(
            ch.kind(),
            "return_statement"
                | "return_expression"
                | "raise_statement"
                | "throw_statement"
                | "break_statement"
                | "break_expression"
                | "continue_statement"
                | "continue_expression"
        ) {
            return true;
        }
        if ch.kind() == "expression_statement" {
            let txt = node_text(ch, src).trim();
            if txt.starts_with("panic!") || txt.starts_with("panic(") {
                return true;
            }
        }
    }
    false
}

fn is_statement_position_if(node: Node<'_>, src: &str, tag: &str) -> bool {
    let Some(parent) = node.parent() else {
        return true;
    };
    if tag == "rust" {
        let in_stmt_slot = parent.kind() == "expression_statement"
            || (parent.kind() == "block" && node.next_named_sibling().is_some());
        if !in_stmt_slot {
            return false;
        }
        // In Rust, deleting `else` requires the `if` consequence to evaluate to `()`.
        let Some(cons) = node.child_by_field_name("consequence") else {
            return false;
        };
        let mut cur = cons.walk();
        let stmts: Vec<Node<'_>> = cons.named_children(&mut cur).collect();
        let Some(last) = stmts.last() else {
            return true;
        };
        let lt = node_text(*last, src).trim();
        return lt.ends_with(';')
            || matches!(
                last.kind(),
                "expression_statement"
                    | "let_declaration"
                    | "return_expression"
                    | "break_expression"
                    | "continue_expression"
            );
    }
    matches!(
        parent.kind(),
        "block"
            | "statement_block"
            | "statement_list"
            | "compound_statement"
            | "expression_statement"
            | "module"
            | "program"
            | "else_clause"
            | "switch_case"
            | "case_clause"
            | "match_arm"
    )
}

/// Returns `true` when a Rust expression (`Some(...)`, `vec![...]`, `&[...]`) is in a position
/// with a concrete expected type (return / tail-return expression or explicitly typed `let`),
/// preventing `E0282: type annotations needed` on untyped `let` bindings.
fn is_rust_typed_or_return_position(node: Node<'_>) -> bool {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "return_expression" => return true,
            "let_declaration" => {
                return parent.child_by_field_name("type").is_some();
            }
            "parenthesized_expression" | "arguments" => {
                cur = parent;
            }
            "call_expression" => {
                // Allow `vec![x]` inside `Some(vec![x])` when `Some(...)` itself is in a typed/return position
                if let Some(f) = parent.child_by_field_name("function")
                    && f.kind() == "identifier"
                {
                    cur = parent;
                } else {
                    return false;
                }
            }
            "block" => {
                // Must be the tail (last named) expression of the block, not followed by `;` or more stmts
                if cur.next_named_sibling().is_some() {
                    return false;
                }
                let Some(grand) = parent.parent() else {
                    return false;
                };
                if grand.kind() == "function_item" {
                    return true;
                }
                if matches!(grand.kind(), "if_expression" | "else_clause" | "match_arm") {
                    cur = grand;
                } else {
                    return false;
                }
            }
            "if_expression" | "else_clause" | "match_arm" | "match_block" | "match_expression" => {
                cur = parent;
            }
            _ => return false,
        }
    }
    false
}

fn find_operator_token_child<'a>(node: Node<'a>, src: &'a str, ops: &[&str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if !ch.is_named() {
            let t = node_text(ch, src).trim();
            if ops.contains(&t) {
                return Some(ch);
            }
        }
    }
    // Python `is not` / `not in` can be a multi-token anonymous child or named `not in`/`is not`
    if let Some(op) = node.child_by_field_name("operator") {
        let t = node_text(op, src).trim();
        if ops.contains(&t) {
            return Some(op);
        }
    }
    None
}

fn is_inside_go_if_err_not_nil(node: Node<'_>, src: &str) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "if_statement"
            && let Some(cond) = p.child_by_field_name("condition")
        {
            let compact: String = node_text(cond, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact == "err!=nil" || compact == "nil!=err" {
                return true;
            }
        }
        cur = p.parent();
    }
    false
}

fn nearest_breakable_ancestor(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind(),
            "for_statement"
                | "for_expression"
                | "for_in_statement"
                | "for_of_statement"
                | "enhanced_for_statement"
                | "foreach_statement"
                | "for_range_loop"
                | "while_statement"
                | "while_expression"
                | "loop_expression"
                | "do_statement"
                | "switch_statement"
                | "switch_expression"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "select_statement"
        ) {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn is_finite_for_loop(loop_node: Node<'_>, src: &str, tag: &str) -> bool {
    match loop_node.kind() {
        "for_statement" => {
            if tag == "python" {
                true
            } else if tag == "go" {
                // Only finite Go `for ... := range ...` (check direct children ONLY so nested
                // `for range` loops inside an outer infinite `for {}` do not misclassify it!)
                let mut cur = loop_node.walk();
                loop_node
                    .children(&mut cur)
                    .any(|ch| ch.kind() == "range_clause")
            } else {
                false
            }
        }
        "for_in_statement" | "for_of_statement" | "enhanced_for_statement" | "foreach_statement"
        | "for_range_loop" => true,
        "for_expression" if tag == "rust" => {
            // Skip unbounded RangeFrom `0..`
            if let Some(val) = loop_node.child_by_field_name("value") {
                let vt = node_text(val, src).trim();
                if val.kind() == "range_expression" && vt.ends_with("..") {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn is_labeled_or_valued_jump(node: Node<'_>, src: &str, tag: &str) -> bool {
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if matches!(
            ch.kind(),
            "label" | "loop_label" | "label_name" | "statement_identifier" | "identifier"
        ) {
            return true;
        }
        // Rust `break val`
        if tag == "rust" && node.kind() == "break_expression" {
            return true;
        }
    }
    let t = node_text(node, src).trim();
    t.contains('\'')
        || (t.starts_with("break ") && t != "break;")
        || (t.starts_with("continue ") && t != "continue;")
}

/// Returns true when a Python `/` binary operator belongs to a `pathlib.Path` join chain
/// (e.g. `Path("a") / "b"` or `base_dir / "a" / "b"`).
fn is_python_path_div(node: Node<'_>, src: &str) -> bool {
    let mut top = node;
    while let Some(parent) = top.parent() {
        if parent.kind() == "binary_operator"
            && find_operator_token_child(parent, src, &["/"]).is_some()
        {
            top = parent;
        } else {
            break;
        }
    }
    let chain_txt = node_text(top, src);
    if chain_txt.contains("Path(")
        || chain_txt.contains("PurePath(")
        || chain_txt.contains("PosixPath(")
        || chain_txt.contains("WindowsPath(")
    {
        return true;
    }
    let mut stack = vec![top];
    while let Some(cur) = stack.pop() {
        if is_string_literal_node(cur) {
            return true;
        }
        if cur.kind() == "binary_operator"
            && find_operator_token_child(cur, src, &["/"]).is_some()
        {
            if let Some(l) = cur.child_by_field_name("left").or_else(|| cur.named_child(0)) {
                stack.push(l);
            }
            if let Some(r) = cur.child_by_field_name("right").or_else(|| cur.named_child(1)) {
                stack.push(r);
            }
        }
    }
    false
}

// ============================================================================
// Main 6-Group AST Candidate Collector
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn collect_candidates_from_ast(
    node: Node<'_>,
    root: Node<'_>,
    src: &str,
    tag: &str,
    start_line: usize,
    end_line: usize,
    arid: &HashSet<usize>,
    go_stats_cache: &mut HashMap<usize, GoScopeStats>,
    out: &mut Vec<AstCandidate>,
) {
    if arid.contains(&node.id()) {
        return;
    }

    let node_start_line = node.start_position().row + 1;
    let node_end_line = node.end_position().row + 1;
    if node_end_line < start_line || node_start_line > end_line {
        return;
    }

    let in_range = node_start_line >= start_line && node_start_line <= end_line;
    let kind = node.kind();

    if in_range {
        // --------------------------------------------------------------------
        // GROUP 1: ROR — Boundary & Equality (84.1%)
        // --------------------------------------------------------------------
        if matches!(
            kind,
            "binary_expression" | "comparison_operator" | "boolean_operator"
        ) && let Some(op_node) = find_operator_token_child(
            node,
            src,
            &[
                "<", "<=", ">", ">=", "==", "!=", "===", "!==", "is", "is not", "in", "not in",
                "??",
            ],
        ) {
            let op = node_text(op_node, src).trim();
            let left = node.child_by_field_name("left").or_else(|| node.named_child(0));
            let right = node
                .child_by_field_name("right")
                .or_else(|| node.named_child(1));

            let mut emit_ror = |new_op: &str, desc: &str, persona: &'static str| {
                out.push(AstCandidate {
                    group_priority: 1,
                    line: op_node.start_position().row + 1,
                    start_byte: op_node.start_byte(),
                    end_byte: op_node.end_byte(),
                    replacement: new_op.to_string(),
                    desc: desc.to_string(),
                    persona,
                });
            };

            let in_eq_method = enclosing_fn_name(node, src)
                .is_some_and(|n| matches!(n, "__eq__" | "equals" | "Equals"));
            let is_self_eq = in_eq_method
                && left.is_some_and(|l| matches!(node_text(l, src).trim(), "self" | "this"));

            let is_minmax_ternary = is_minmax_ternary_condition(node, src);
            match op {
                "<" if !is_minmax_ternary => {
                    let skip_unsigned = tag == "rust"
                        && left.is_some_and(|l| is_rust_unsigned_len_expr(l, src))
                        && right.is_some_and(|r| is_numeric_val(r, src, &["0"]));
                    if !skip_unsigned {
                        emit_ror("<=", "Lt -> LtE", "Red1_BoundaryHunter");
                    }
                }
                "<=" if !is_minmax_ternary => {
                    // DO NOT ban `.len() <= 0` -> `< 0`!
                    // Only skip provably-equivalent `if x <= 0: return 0; return x * k` clamps.
                    if !is_zero_product_clamp_lte(node, src) {
                        emit_ror("<", "LtE -> Lt", "Red1_BoundaryHunter");
                    }
                }
                ">" if !is_minmax_ternary => {
                    // DO NOT ban `.len() > 0` -> `>= 0`!
                    emit_ror(">=", "Gt -> GtE", "Red1_BoundaryHunter");
                }
                ">=" if !is_minmax_ternary => {
                    let skip_unsigned = tag == "rust"
                        && left.is_some_and(|l| is_rust_unsigned_len_expr(l, src))
                        && right.is_some_and(|r| is_numeric_val(r, src, &["0"]));
                    if !skip_unsigned {
                        emit_ror(">", "GtE -> Gt", "Red1_BoundaryHunter");
                    }
                }
                "==" if !is_self_eq => emit_ror("!=", "Eq -> NotEq", "Red1_BoundaryHunter"),
                "!=" if !is_self_eq => emit_ror("==", "NotEq -> Eq", "Red1_BoundaryHunter"),
                "===" => emit_ror("!==", "StrictEq -> StrictNotEq", "Red1_BoundaryHunter"),
                "!==" => emit_ror("===", "StrictNotEq -> StrictEq", "Red1_BoundaryHunter"),
                "is" if tag == "python" && !is_self_eq => {
                    emit_ror("is not", "Is -> IsNot", "Red3_ChaosPoisoner");
                }
                "is not" if tag == "python" && !is_self_eq => {
                    emit_ror("is", "IsNot -> Is", "Red3_ChaosPoisoner");
                }
                "in" if tag == "python" => {
                    let in_comprehension = node
                        .parent()
                        .is_some_and(|p| p.kind().contains("comprehension") || p.kind() == "if_clause");
                    if !in_comprehension {
                        emit_ror("not in", "In -> NotIn", "Red3_ChaosPoisoner");
                    }
                }
                "not in" if tag == "python" => {
                    emit_ror("in", "NotIn -> In", "Red3_ChaosPoisoner");
                }
                "??" if matches!(tag, "typescript" | "tsx" | "javascript") => {
                    emit_ror("||", "NullishCoalesce -> LogicalOr", "Red1_BoundaryHunter");
                }
                _ => {}
            }
        }

        // Rust 2-sided range `a..b` <-> `a..=b` (skip `..`, `..b`, `a..`, struct update, range patterns)
        if tag == "rust" && kind == "range_expression" {
            let mut cur = node.walk();
            let named_kids: Vec<Node<'_>> = node.named_children(&mut cur).collect();
            if named_kids.len() == 2
                && let Some(op_node) = find_operator_token_child(node, src, &["..", "..="])
            {
                let op = node_text(op_node, src).trim();
                let (rep, desc) = if op == ".." {
                    ("..=", "Range -> RangeInclusive")
                } else {
                    ("..", "RangeInclusive -> Range")
                };
                out.push(AstCandidate {
                    group_priority: 1,
                    line: op_node.start_position().row + 1,
                    start_byte: op_node.start_byte(),
                    end_byte: op_node.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }
        }

        // Rust `.is_some()` <-> `.is_none()`, `.is_ok()` <-> `.is_err()`
        if tag == "rust"
            && kind == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
            && func.kind() == "field_expression"
            && let Some(field) = func.child_by_field_name("field")
            && let Some(args) = node.child_by_field_name("arguments")
            && args.named_child_count() == 0
        {
            let fname = node_text(field, src).trim();
            let swapped = match fname {
                "is_some" => Some(("is_none", "IsSome -> IsNone")),
                "is_none" => Some(("is_some", "IsNone -> IsSome")),
                "is_ok" => Some(("is_err", "IsOk -> IsErr")),
                "is_err" => Some(("is_ok", "IsErr -> IsOk")),
                _ => None,
            };
            if let Some((rep, desc)) = swapped {
                out.push(AstCandidate {
                    group_priority: 1,
                    line: field.start_position().row + 1,
                    start_byte: field.start_byte(),
                    end_byte: field.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }
        }

        // --------------------------------------------------------------------
        // GROUP 2: LCR — Guard-Bypass & Clause Subsumption (83.2%)
        // --------------------------------------------------------------------
        if matches!(kind, "if_statement" | "if_expression" | "elif_clause") {
            let cond_node_opt = node.child_by_field_name("condition");
            if let Some(cond_node) = cond_node_opt {
                let raw_cond = node_text(cond_node, src);
                let skip_guard_bypass =
                    // Rust `if let` / `let_chain`
                    (tag == "rust" && subtree_contains_kind(cond_node, &["let_condition", "let_chain"]))
                    // Python walrus `:=`
                    || (tag == "python" && subtree_contains_kind(cond_node, &["named_expression"]))
                    // Assignment in condition
                    || subtree_contains_kind(
                        cond_node,
                        &["assignment_expression", "assignment", "augmented_assignment"],
                    )
                    // Java / C# pattern variables
                    || (matches!(tag, "java" | "csharp")
                        && subtree_contains_kind(
                            cond_node,
                            &[
                                "is_pattern_expression",
                                "declaration_pattern",
                                "var_pattern",
                                "pattern",
                                "instanceof_expression",
                            ],
                        ))
                    // C / C++ `if (int x = ...)` init-declarations in condition
                    || (matches!(tag, "c" | "cpp")
                        && subtree_contains_kind(cond_node, &["declaration", "init_declarator"]))
                    // TS narrowing predicates
                    || (matches!(tag, "typescript" | "tsx") && is_ts_narrowing_condition(raw_cond));

                if !skip_guard_bypass {
                    let (is_len_gte0, is_len_lt0) = is_len_tautology_cond(raw_cond);
                    let consequence = node
                        .child_by_field_name("consequence")
                        .or_else(|| node.child_by_field_name("body"));
                    let has_else = node.child_by_field_name("alternative").is_some()
                        || {
                            let mut c = node.walk();
                            node.named_children(&mut c)
                                .any(|ch| matches!(ch.kind(), "else_clause" | "elif_clause"))
                        };
                    let is_early_exit = !has_else
                        && consequence.is_some_and(|b| block_has_early_exit(b, src));

                    // Strip outer parens for brace `parenthesized_expression` / `condition_clause`
                    let (inner_s, inner_e, inner_txt) = if matches!(
                        cond_node.kind(),
                        "parenthesized_expression" | "condition_clause"
                    ) && raw_cond.starts_with('(')
                        && raw_cond.ends_with(')')
                    {
                        (
                            cond_node.start_byte() + 1,
                            cond_node.end_byte() - 1,
                            &raw_cond[1..raw_cond.len() - 1],
                        )
                    } else {
                        (cond_node.start_byte(), cond_node.end_byte(), raw_cond)
                    };

                    let (false_and, true_or) = if tag == "python" {
                        (
                            format!("False and ({})", inner_txt.trim()),
                            format!("True or ({})", inner_txt.trim()),
                        )
                    } else if matches!(tag, "c" | "cpp") {
                        (
                            format!("0 && ({})", inner_txt.trim()),
                            format!("1 || ({})", inner_txt.trim()),
                        )
                    } else {
                        (
                            format!("false && ({})", inner_txt.trim()),
                            format!("true || ({})", inner_txt.trim()),
                        )
                    };

                    if is_early_exit {
                        if !is_len_lt0 {
                            out.push(AstCandidate {
                                group_priority: 2,
                                line: cond_node.start_position().row + 1,
                                start_byte: inner_s,
                                end_byte: inner_e,
                                replacement: false_and,
                                desc: "GuardBypass -> False".to_string(),
                                persona: "Red3_ChaosPoisoner",
                            });
                        }
                    } else if has_else {
                        if !is_len_lt0 {
                            out.push(AstCandidate {
                                group_priority: 2,
                                line: cond_node.start_position().row + 1,
                                start_byte: inner_s,
                                end_byte: inner_e,
                                replacement: false_and,
                                desc: "GuardBypass -> False".to_string(),
                                persona: "Red3_ChaosPoisoner",
                            });
                        }
                        if !is_len_gte0 {
                            out.push(AstCandidate {
                                group_priority: 2,
                                line: cond_node.start_position().row + 1,
                                start_byte: inner_s,
                                end_byte: inner_e,
                                replacement: true_or,
                                desc: "GuardBypass -> True".to_string(),
                                persona: "Red3_ChaosPoisoner",
                            });
                        }
                    } else if !is_len_gte0 {
                        out.push(AstCandidate {
                            group_priority: 2,
                            line: cond_node.start_position().row + 1,
                            start_byte: inner_s,
                            end_byte: inner_e,
                            replacement: true_or,
                            desc: "GuardAllow -> True".to_string(),
                            persona: "Red3_ChaosPoisoner",
                        });
                    }
                }
            }
        }

        // `RemExpCond` (`a && b` / `a || b` -> flip connector + clause subsumption `{a, b}`)
        if matches!(kind, "binary_expression" | "boolean_operator")
            && !(tag == "rust" && subtree_contains_kind(node, &["let_condition", "let_chain"]))
            && let Some(op_node) = find_operator_token_child(node, src, &["&&", "||", "and", "or"])
        {
            let op = node_text(op_node, src).trim();
            let (flip_rep, flip_desc) = match op {
                "&&" => ("||", "And -> Or"),
                "||" => ("&&", "Or -> And"),
                "and" => ("or", "And -> Or"),
                "or" => ("and", "Or -> And"),
                _ => ("", ""),
            };
            if !flip_rep.is_empty() {
                out.push(AstCandidate {
                    group_priority: 2,
                    line: op_node.start_position().row + 1,
                    start_byte: op_node.start_byte(),
                    end_byte: op_node.end_byte(),
                    replacement: flip_rep.to_string(),
                    desc: flip_desc.to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left").or_else(|| node.named_child(0)),
                node.child_by_field_name("right").or_else(|| node.named_child(1)),
            ) {
                let lhs_txt = node_text(lhs, src).trim();
                let rhs_txt = node_text(rhs, src).trim();
                if !lhs_txt.is_empty() {
                    out.push(AstCandidate {
                        group_priority: 2,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: lhs_txt.to_string(),
                        desc: "RemExpCond -> KeepLHS".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
                if !rhs_txt.is_empty() && !is_lhs_null_or_guard(lhs, src) {
                    out.push(AstCandidate {
                        group_priority: 2,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: rhs_txt.to_string(),
                        desc: "RemExpCond -> KeepRHS".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
            }
        }

        // --------------------------------------------------------------------
        // GROUP 3: SBR / SDL — Void Side-Effect & Branch Deletion (82.7%)
        // --------------------------------------------------------------------
        // 3a. Void call / field assignment statement deletion
        let is_go_direct_sdl = tag == "go"
            && node.parent().is_some_and(|p| p.kind() == "statement_list")
            && (kind == "call_expression"
                || (kind == "assignment_statement"
                    && find_operator_token_child(node, src, &["="]).is_some()
                    && node.child_by_field_name("left").is_some_and(|l| {
                        subtree_contains_kind(l, &["selector_expression", "index_expression"])
                    })));
        if kind == "expression_statement" || is_go_direct_sdl {
            let stmt_txt = node_text(node, src).trim();
            let rust_has_semi = tag != "rust" || stmt_txt.ends_with(';');
            let inner = if is_go_direct_sdl {
                Some(node)
            } else {
                node.named_child(0)
            };
            let is_deletable_side_effect = is_go_direct_sdl
                || inner.is_some_and(|ch| {
                    let ck = ch.kind();
                    let is_void_call = matches!(
                        ck,
                        "call" | "call_expression" | "method_invocation" | "invocation_expression"
                    );
                    let is_field_assign = matches!(ck, "assignment" | "assignment_expression")
                        && ch.child_by_field_name("left").is_some_and(|l| {
                            matches!(
                                l.kind(),
                                "attribute"
                                    | "member_expression"
                                    | "field_expression"
                                    | "field_access"
                                    | "member_access_expression"
                                    | "selector_expression"
                                    | "subscript"
                                    | "subscript_expression"
                                    | "index_expression"
                            )
                        });
                    is_void_call || is_field_assign
                });
            // Skip standalone Python `a >> b` DSL statements
            let is_py_dsl_shift = tag == "python"
                && inner.is_some_and(|ch| ch.kind() == "binary_operator");

            if rust_has_semi && is_deletable_side_effect && !is_py_dsl_shift {
                let go_ok = if tag == "go" {
                    let fn_n = enclosing_fn_node(node);
                    let key = fn_n.map(|f| f.id()).unwrap_or(0);
                    let stats = go_stats_cache
                        .entry(key)
                        .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
                    go_deletion_is_safe(node, src, stats)
                } else {
                    true
                };
                if go_ok {
                    let rep = if tag == "python" { "pass" } else { "" };
                    out.push(AstCandidate {
                        group_priority: 3,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: rep.to_string(),
                        desc: "SDL -> DeleteSideEffect".to_string(),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            }
        }

        // 3b. Python-only `raise` -> `pass` (in except/else/multi-stmt if; no dup with single-stmt GuardBypass)
        if tag == "python" && kind == "raise_statement" {
            let parent_block = node.parent();
            let grand = parent_block.and_then(|b| b.parent());
            let is_single_stmt_if = parent_block.is_some_and(|b| b.named_child_count() == 1)
                && grand.is_some_and(|g| matches!(g.kind(), "if_statement" | "elif_clause"));
            let in_allowed_parent = grand.is_some_and(|g| {
                matches!(
                    g.kind(),
                    "except_clause" | "else_clause" | "if_statement" | "elif_clause"
                )
            });
            if in_allowed_parent && !is_single_stmt_if {
                out.push(AstCandidate {
                    group_priority: 3,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: "pass".to_string(),
                    desc: "Raise -> Pass".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }

        // 3c. `else` branch deletion (Python/JS or statement-position if/else without mandatory return)
        if kind == "else_clause" {
            let parent_if = node.parent();
            let stmt_pos = parent_if.is_some_and(|p| is_statement_position_if(p, src, tag));
            let else_has_return = subtree_contains_kind(
                node,
                &["return_statement", "return_expression", "throw_statement", "raise_statement"],
            );
            let lang_ok = matches!(tag, "python" | "javascript" | "typescript" | "tsx")
                || (stmt_pos && !else_has_return);
            let go_ok = if tag == "go" {
                let fn_n = enclosing_fn_node(node);
                let key = fn_n.map(|f| f.id()).unwrap_or(0);
                let stats = go_stats_cache
                    .entry(key)
                    .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
                go_deletion_is_safe(node, src, stats)
            } else {
                true
            };
            if lang_ok && stmt_pos && go_ok && !else_has_return {
                out.push(AstCandidate {
                    group_priority: 3,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: String::new(),
                    desc: "SBR -> DeleteElse".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }

        // 3d. Rust `match` arm deletion ONLY when an unguarded trailing `_ =>` arm exists
        if tag == "rust" && kind == "match_block" {
            let mut cur = node.walk();
            let arms: Vec<Node<'_>> = node
                .named_children(&mut cur)
                .filter(|c| c.kind() == "match_arm")
                .collect();
            let has_unguarded_wildcard = arms.last().is_some_and(|last_arm| {
                if let Some(pat) = last_arm.child_by_field_name("pattern") {
                    let pt = node_text(pat, src).trim();
                    pt == "_"
                        && pat.child_by_field_name("condition").is_none()
                        && !node_text(*last_arm, src).contains(" if ")
                } else {
                    false
                }
            });
            if has_unguarded_wildcard && arms.len() >= 2 {
                for arm in &arms[..arms.len() - 1] {
                    let arm_line = arm.start_position().row + 1;
                    if arm_line >= start_line && arm_line <= end_line && !arid.contains(&arm.id()) {
                        // Consume trailing comma after arm if present
                        let mut end_b = arm.end_byte();
                        if let Some(tail) = src.get(end_b..) {
                            let ws = tail.len() - tail.trim_start().len();
                            if tail[ws..].starts_with(',') {
                                end_b += ws + 1;
                            }
                        }
                        out.push(AstCandidate {
                            group_priority: 3,
                            line: arm_line,
                            start_byte: arm.start_byte(),
                            end_byte: end_b,
                            replacement: String::new(),
                            desc: "SBR -> DeleteMatchArm".to_string(),
                            persona: "Red3_ChaosPoisoner",
                        });
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // GROUP 4: Type-Safe Return & Same-Type Chaining Omission
        // --------------------------------------------------------------------
        // 4a. Return value mutations
        if matches!(kind, "return_statement" | "return_expression") {
            let ret_val = node.named_child(0);
            if let Some(val) = ret_val {
                let vt = node_text(val, src).trim();
                match tag {
                    "python" => {
                        if vt == "0" {
                            out.push(AstCandidate {
                                group_priority: 4,
                                line: val.start_position().row + 1,
                                start_byte: val.start_byte(),
                                end_byte: val.end_byte(),
                                replacement: "1".to_string(),
                                desc: "ReturnZero -> ReturnOne".to_string(),
                                persona: "Red2_SideEffectNullifier",
                            });
                        } else if vt == "-1" {
                            out.push(AstCandidate {
                                group_priority: 4,
                                line: val.start_position().row + 1,
                                start_byte: val.start_byte(),
                                end_byte: val.end_byte(),
                                replacement: "1".to_string(),
                                desc: "ReturnNegOne -> ReturnOne".to_string(),
                                persona: "Red2_SideEffectNullifier",
                            });
                        } else if vt != "None"
                            && vt != "True"
                            && vt != "False"
                            && !vt.is_empty()
                            && python_enclosing_fn_allows_none_return(node, src)
                            && !matches!(
                                val.kind(),
                                "integer"
                                    | "float"
                                    | "string"
                                    | "none"
                                    | "true"
                                    | "false"
                                    | "identifier"
                            )
                        {
                            out.push(AstCandidate {
                                group_priority: 4,
                                line: val.start_position().row + 1,
                                start_byte: val.start_byte(),
                                end_byte: val.end_byte(),
                                replacement: "None".to_string(),
                                desc: "ReturnExpr -> None".to_string(),
                                persona: "Red2_SideEffectNullifier",
                            });
                        }
                    }
                    "go" => {
                        // Go `return ..., err` -> `return ..., nil` ONLY inside `if err != nil`
                        if is_inside_go_if_err_not_nil(node, src) {
                            let mut cur = node.walk();
                            let exprs: Vec<Node<'_>> = if val.kind() == "expression_list" {
                                let mut c2 = val.walk();
                                val.named_children(&mut c2).collect()
                            } else {
                                node.named_children(&mut cur).collect()
                            };
                            if let Some(last_e) = exprs.last()
                                && last_e.kind() == "identifier"
                                && node_text(*last_e, src).trim() == "err"
                            {
                                out.push(AstCandidate {
                                    group_priority: 4,
                                    line: last_e.start_position().row + 1,
                                    start_byte: last_e.start_byte(),
                                    end_byte: last_e.end_byte(),
                                    replacement: "nil".to_string(),
                                    desc: "ReturnErr -> Nil".to_string(),
                                    persona: "Red3_ChaosPoisoner",
                                });
                            }
                        }
                    }
                    "typescript" | "tsx" | "javascript"
                        if val.kind() == "array" && val.named_child_count() > 0 =>
                    {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "[]".to_string(),
                            desc: "ReturnArray -> EmptyArray".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                    _ => {}
                }
                if tag != "python" {
                    if vt == "0" {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "1".to_string(),
                            desc: "ReturnZero -> ReturnOne".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    } else if vt == "-1" {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "1".to_string(),
                            desc: "ReturnNegOne -> ReturnOne".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                }
            }
        }

        // Rust type-safe return/typed-let mutations: `Some(x)` -> `None`, `vec![...]` -> `vec![]`, `&[...]` -> `&[]`
        if tag == "rust" && is_rust_typed_or_return_position(node) {
            if kind == "call_expression"
                && let Some(func) = node.child_by_field_name("function")
                && node_text(func, src).trim() == "Some"
            {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: "None".to_string(),
                    desc: "Some -> None".to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            }
            if kind == "macro_invocation"
                && let Some(mac) = node.child_by_field_name("macro")
                && node_text(mac, src).trim() == "vec"
            {
                let full = node_text(node, src).trim();
                if full != "vec![]" && full != "vec!()" && full != "vec!{}" {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: "vec![]".to_string(),
                        desc: "VecLiteral -> EmptyVec".to_string(),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            }
            if kind == "reference_expression"
                && let Some(val) = node.child_by_field_name("value")
                && val.kind() == "array_expression"
                && val.named_child_count() > 0
            {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: "&[]".to_string(),
                    desc: "SliceLiteral -> EmptySlice".to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            }
        }

        // 4b. Python high-signal 1-arg `RemConvFunc` (`abs` and non-condition `bool` only).
        // Deliberately excludes `list`/`tuple`/`set`/`float`/`sorted`, which are overwhelmingly
        // equivalent defensive copies/normalizations in real Python code (Suite 6 audit).
        if tag == "python"
            && kind == "call"
            && let Some(func) = node.child_by_field_name("function")
            && let Some(args) = node.child_by_field_name("arguments")
            && func.kind() == "identifier"
            && args.named_child_count() == 1
        {
            let fname = node_text(func, src).trim();
            let in_implicit_truthy_ctx = node.parent().is_some_and(|p| {
                matches!(
                    p.kind(),
                    "if_statement"
                        | "elif_clause"
                        | "while_statement"
                        | "assert_statement"
                        | "not_operator"
                ) && (p.kind() == "not_operator"
                    || p.child_by_field_name("condition")
                        .is_some_and(|c| c.id() == node.id()))
            });
            if fname == "abs" || (fname == "bool" && !in_implicit_truthy_ctx) {
                let arg = args.named_child(0).unwrap();
                if !matches!(
                    arg.kind(),
                    "keyword_argument"
                        | "list_splat"
                        | "dictionary_splat"
                        | "generator_expression"
                ) {
                    let arg_txt = node_text(arg, src).trim();
                    if !arg_txt.is_empty() && !arg_txt.contains(" for ") {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: node.start_position().row + 1,
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                            replacement: arg_txt.to_string(),
                            desc: format!("RemConvFunc -> Drop {}", fname),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                }
            }
        }

        // 4c. Same-Type Chaining Omission & Safe Library Pairs
        if matches!(
            kind,
            "call" | "call_expression" | "method_invocation" | "invocation_expression"
        ) {
            // Go `strings.TrimSpace/ToLower/ToUpper` & `strings.HasPrefix`/`HasSuffix`, `Index`/`LastIndex`
            if tag == "go"
                && kind == "call_expression"
                && let Some(func) = node.child_by_field_name("function")
                && func.kind() == "selector_expression"
                && let Some(op) = func.child_by_field_name("operand")
                && let Some(field) = func.child_by_field_name("field")
                && node_text(op, src).trim() == "strings"
            {
                let fname = node_text(field, src).trim();
                if matches!(fname, "TrimSpace" | "ToLower" | "ToUpper")
                    && let Some(args) = node.child_by_field_name("arguments")
                    && args.named_child_count() == 1
                {
                    let fn_n = enclosing_fn_node(node);
                    let key = fn_n.map(|f| f.id()).unwrap_or(0);
                    let stats = go_stats_cache
                        .entry(key)
                        .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
                    if stats.file_pkg_refs.get("strings").copied().unwrap_or(0) >= 2 {
                        let arg_txt = node_text(args.named_child(0).unwrap(), src).trim();
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: node.start_position().row + 1,
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                            replacement: arg_txt.to_string(),
                            desc: format!("OmitChain -> Drop strings.{}", fname),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                } else if let Some((rep, desc)) = match fname {
                    "HasPrefix" => Some(("HasSuffix", "HasPrefix -> HasSuffix")),
                    "HasSuffix" => Some(("HasPrefix", "HasSuffix -> HasPrefix")),
                    "Index" => Some(("LastIndex", "Index -> LastIndex")),
                    "LastIndex" => Some(("Index", "LastIndex -> Index")),
                    _ => None,
                } {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: field.start_position().row + 1,
                        start_byte: field.start_byte(),
                        end_byte: field.end_byte(),
                        replacement: rep.to_string(),
                        desc: desc.to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            }

            // Receiver-method chaining across Rust, Python, TS/JS, Java, C#
            let recv_and_method: Option<(Node<'_>, Node<'_>)> = match kind {
                "call" if tag == "python" => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "attribute")
                    .and_then(|f| {
                        Some((
                            f.child_by_field_name("object")?,
                            f.child_by_field_name("attribute")?,
                        ))
                    }),
                "call_expression" if tag == "rust" => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "field_expression")
                    .and_then(|f| {
                        Some((
                            f.child_by_field_name("value")?,
                            f.child_by_field_name("field")?,
                        ))
                    }),
                "call_expression" if matches!(tag, "typescript" | "tsx" | "javascript") => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "member_expression")
                    .and_then(|f| {
                        Some((
                            f.child_by_field_name("object")?,
                            f.child_by_field_name("property")?,
                        ))
                    }),
                "method_invocation" if tag == "java" => node
                    .child_by_field_name("object")
                    .zip(node.child_by_field_name("name")),
                "invocation_expression" if tag == "csharp" => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "member_access_expression")
                    .and_then(|f| {
                        Some((
                            f.child_by_field_name("expression")?,
                            f.child_by_field_name("name")?,
                        ))
                    }),
                _ => None,
            };

            if let Some((recv, meth)) = recv_and_method {
                let mname = node_text(meth, src).trim();
                let omit_allowed = match tag {
                    "rust" => {
                        // Rust `.trim()`/`.trim_start()`/`.trim_end()` ONLY when receiver of a chained method call
                        // (guarantees 0% String vs &str compile errors via Deref!).
                        matches!(mname, "trim" | "trim_start" | "trim_end")
                            && node.parent().is_some_and(|p| p.kind() == "field_expression")
                    }
                    "python" => matches!(
                        mname,
                        "strip" | "lstrip" | "rstrip" | "lower" | "upper" | "casefold" | "replace"
                    ),
                    "typescript" | "tsx" | "javascript" => matches!(
                        mname,
                        "trim"
                            | "trimStart"
                            | "trimEnd"
                            | "toLowerCase"
                            | "toUpperCase"
                            | "replace"
                            | "replaceAll"
                    ),
                    "java" => matches!(mname, "trim" | "toLowerCase" | "toUpperCase" | "replace"),
                    "csharp" => matches!(
                        mname,
                        "Trim"
                            | "TrimStart"
                            | "TrimEnd"
                            | "ToLower"
                            | "ToLowerInvariant"
                            | "ToUpper"
                            | "ToUpperInvariant"
                            | "Replace"
                    ),
                    _ => false,
                };
                if omit_allowed {
                    let recv_txt = node_text(recv, src).trim();
                    if !recv_txt.is_empty() {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: meth.start_position().row + 1,
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                            replacement: recv_txt.to_string(),
                            desc: format!("OmitChain -> Drop .{}()", mname),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                }

                // Safe library method pairs
                let lib_swap = match mname {
                    "starts_with" => Some(("ends_with", "StartsWith -> EndsWith")),
                    "ends_with" => Some(("starts_with", "EndsWith -> StartsWith")),
                    "startswith" => Some(("endswith", "StartsWith -> EndsWith")),
                    "endswith" => Some(("startswith", "EndsWith -> StartsWith")),
                    "startsWith" => Some(("endsWith", "StartsWith -> EndsWith")),
                    "endsWith" => Some(("startsWith", "EndsWith -> StartsWith")),
                    "StartsWith" => Some(("EndsWith", "StartsWith -> EndsWith")),
                    "EndsWith" => Some(("StartsWith", "EndsWith -> StartsWith")),
                    "indexOf" => Some(("lastIndexOf", "IndexOf -> LastIndexOf")),
                    "lastIndexOf" => Some(("indexOf", "LastIndexOf -> IndexOf")),
                    "IndexOf" => Some(("LastIndexOf", "IndexOf -> LastIndexOf")),
                    "LastIndexOf" => Some(("IndexOf", "LastIndexOf -> IndexOf")),
                    "find" if matches!(tag, "rust" | "python") => Some(("rfind", "Find -> RFind")),
                    "rfind" if matches!(tag, "rust" | "python") => Some(("find", "RFind -> Find")),
                    _ => None,
                };
                if let Some((rep, desc)) = lib_swap {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: meth.start_position().row + 1,
                        start_byte: meth.start_byte(),
                        end_byte: meth.end_byte(),
                        replacement: rep.to_string(),
                        desc: desc.to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            }

            // Built-in `min` <-> `max` swap (Python bare min/max, JS/TS Math.min/max, Rust ::min/::max)
            let min_max_target: Option<(Node<'_>, &str)> = match kind {
                "call" if tag == "python" => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .and_then(|f| {
                        let name = node_text(f, src).trim();
                        if !matches!(name, "min" | "max") {
                            return None;
                        }
                        let args = node.child_by_field_name("arguments")?;
                        let mut pos_count = 0usize;
                        let mut c = args.walk();
                        for ch in args.named_children(&mut c) {
                            if !matches!(
                                ch.kind(),
                                "keyword_argument" | "list_splat" | "dictionary_splat" | "comment"
                            ) {
                                pos_count += 1;
                            }
                        }
                        if pos_count >= 2 {
                            Some((f, if name == "min" { "max" } else { "min" }))
                        } else {
                            None
                        }
                    }),
                "call_expression" if matches!(tag, "typescript" | "tsx" | "javascript") => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "member_expression")
                    .and_then(|f| {
                        let obj = f.child_by_field_name("object")?;
                        let prop = f.child_by_field_name("property")?;
                        if node_text(obj, src).trim() != "Math" {
                            return None;
                        }
                        let name = node_text(prop, src).trim();
                        if !matches!(name, "min" | "max") {
                            return None;
                        }
                        let args = node.child_by_field_name("arguments")?;
                        let mut pos_count = 0usize;
                        let mut c = args.walk();
                        for ch in args.named_children(&mut c) {
                            if !matches!(ch.kind(), "comment" | "spread_element") {
                                pos_count += 1;
                            }
                        }
                        if pos_count >= 2 {
                            Some((prop, if name == "min" { "max" } else { "min" }))
                        } else {
                            None
                        }
                    }),
                "call_expression" if tag == "rust" => node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "scoped_identifier")
                    .and_then(|f| {
                        let full = node_text(f, src).trim();
                        if !full.ends_with("::min") && !full.ends_with("::max") {
                            return None;
                        }
                        let name_node = f.child_by_field_name("name")?;
                        let name = node_text(name_node, src).trim();
                        if !matches!(name, "min" | "max") {
                            return None;
                        }
                        let args = node.child_by_field_name("arguments")?;
                        let mut pos_count = 0usize;
                        let mut c = args.walk();
                        for ch in args.named_children(&mut c) {
                            if !matches!(ch.kind(), "line_comment" | "block_comment") {
                                pos_count += 1;
                            }
                        }
                        if pos_count >= 2 {
                            Some((name_node, if name == "min" { "max" } else { "min" }))
                        } else {
                            None
                        }
                    }),
                _ => None,
            };
            if let Some((fn_node, rep)) = min_max_target {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: fn_node.start_position().row + 1,
                    start_byte: fn_node.start_byte(),
                    end_byte: fn_node.end_byte(),
                    replacement: rep.to_string(),
                    desc: "CALL (min_max_swap)".to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }

            // Python 1-arg `range(n)` -> `range((n) - 1)` off-by-one boundary check
            if tag == "python"
                && kind == "call"
                && let Some(func) = node.child_by_field_name("function")
                && func.kind() == "identifier"
                && node_text(func, src).trim() == "range"
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut named_args = Vec::new();
                let mut c = args.walk();
                for ch in args.named_children(&mut c) {
                    if ch.kind() != "comment" {
                        named_args.push(ch);
                    }
                }
                if named_args.len() == 1 {
                    let arg = named_args[0];
                    if !matches!(
                        arg.kind(),
                        "keyword_argument" | "list_splat" | "dictionary_splat"
                    ) {
                        let arg_txt = node_text(arg, src).trim();
                        if !arg_txt.is_empty() && arg_txt != "0" && arg_txt != "0.0" {
                            out.push(AstCandidate {
                                group_priority: 5,
                                line: arg.start_position().row + 1,
                                start_byte: arg.start_byte(),
                                end_byte: arg.end_byte(),
                                replacement: format!("({}) - 1", arg_txt),
                                desc: "BOUNDARY (py_range_slice)".to_string(),
                                persona: "Red1_BoundaryHunter",
                            });
                        }
                    }
                }
            }
        }

        // Python slice off-by-one: `[1:]` -> `[0:]` and `[:-1]` -> `[:]`
        if tag == "python" && kind == "slice" {
            let mut colon_count = 0usize;
            let mut start_expr: Option<Node<'_>> = None;
            let mut stop_expr: Option<Node<'_>> = None;
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if !ch.is_named() {
                    if node_text(ch, src) == ":" {
                        colon_count += 1;
                    }
                    continue;
                }
                if ch.kind() == "comment" {
                    continue;
                }
                if colon_count == 0 {
                    start_expr = Some(ch);
                } else if colon_count == 1 {
                    stop_expr = Some(ch);
                }
            }
            if colon_count == 1 {
                if let (Some(st), None) = (start_expr, stop_expr) {
                    if node_text(st, src).trim() == "1" {
                        out.push(AstCandidate {
                            group_priority: 5,
                            line: st.start_position().row + 1,
                            start_byte: st.start_byte(),
                            end_byte: st.end_byte(),
                            replacement: "0".to_string(),
                            desc: "BOUNDARY (py_range_slice)".to_string(),
                            persona: "Red1_BoundaryHunter",
                        });
                    }
                } else if let (None, Some(sp)) = (start_expr, stop_expr) {
                    let compact_stop: String = node_text(sp, src)
                        .chars()
                        .filter(|ch| !ch.is_whitespace())
                        .collect();
                    if compact_stop == "-1" {
                        out.push(AstCandidate {
                            group_priority: 5,
                            line: sp.start_position().row + 1,
                            start_byte: sp.start_byte(),
                            end_byte: sp.end_byte(),
                            replacement: String::new(),
                            desc: "BOUNDARY (py_range_slice)".to_string(),
                            persona: "Red1_BoundaryHunter",
                        });
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // GROUP 5: AOR — Arithmetic, Bitwise & Self-Assign (75.4%)
        // --------------------------------------------------------------------
        if matches!(kind, "binary_expression" | "binary_operator") {
            let is_standalone_py_stmt =
                tag == "python" && node.parent().is_some_and(|p| p.kind() == "expression_statement");
            if !is_standalone_py_stmt
                && let Some(op_node) = find_operator_token_child(
                    node,
                    src,
                    &["+", "-", "*", "/", "//", "**", "%", "&", "|", "^", "<<", ">>"],
                )
            {
                let op = node_text(op_node, src).trim();
                let left = node.child_by_field_name("left").or_else(|| node.named_child(0));
                let right = node
                    .child_by_field_name("right")
                    .or_else(|| node.named_child(1));
                let has_str = left.is_some_and(is_string_literal_node)
                    || right.is_some_and(is_string_literal_node);

                let mut emit_aor = |rep: &str, desc: &str| {
                    out.push(AstCandidate {
                        group_priority: 5,
                        line: op_node.start_position().row + 1,
                        start_byte: op_node.start_byte(),
                        end_byte: op_node.end_byte(),
                        replacement: rep.to_string(),
                        desc: desc.to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                };

                match op {
                    "+" if !has_str && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                        // KEEP `x + 1`!
                        emit_aor("-", "Add -> Sub");
                    }
                    "-" if !has_str && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                        // KEEP `x - 1`!
                        emit_aor("+", "Sub -> Add");
                    }
                    "*" if !has_str
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) =>
                    {
                        if tag == "python" {
                            emit_aor("//", "Mult -> FloorDiv");
                        } else {
                            emit_aor("/", "Mult -> Div");
                        }
                    }
                    "/" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                        if tag == "python" {
                            if !has_str && !is_python_path_div(node, src) {
                                emit_aor("//", "AOR (py_div_swap)");
                                emit_aor("*", "Div -> Mult");
                            }
                        } else {
                            emit_aor("*", "Div -> Mult");
                        }
                    }
                    "//" if tag == "python"
                        && !has_str
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) =>
                    {
                        emit_aor("/", "AOR (py_div_swap)");
                        emit_aor("*", "FloorDiv -> Mult");
                    }
                    "**" if tag == "python"
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["1"])) =>
                    {
                        emit_aor("*", "Pow -> Mult");
                    }
                    "%" if !has_str
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1"])) =>
                    {
                        emit_aor("*", "Mod -> Mult");
                    }
                    "&" => emit_aor("|", "BitAnd -> BitOr"),
                    "|" => emit_aor("&", "BitOr -> BitAnd"),
                    "^" => emit_aor("&", "BitXor -> BitAnd"),
                    "<<" if !is_stream_shift_expr(node, src)
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
                    {
                        emit_aor(">>", "Shl -> Shr");
                    }
                    ">>" if !is_stream_shift_expr(node, src)
                        && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
                    {
                        emit_aor("<<", "Shr -> Shl");
                    }
                    _ => {}
                }
            }
        }

        // Compound / Self-Assignments (`+=`, `-=`, `*=`, `/=`, `//=`, `|=`, `&=`, `<<=`, `>>=`)
        if matches!(
            kind,
            "augmented_assignment"
                | "augmented_assignment_expression"
                | "compound_assignment_expr"
                | "assignment_expression"
                | "assignment_statement"
        ) && let Some(op_node) = find_operator_token_child(
            node,
            src,
            &["+=", "-=", "*=", "/=", "//=", "|=", "&=", "<<=", ">>="],
        ) {
            let op = node_text(op_node, src).trim();
            let right = node
                .child_by_field_name("right")
                .or_else(|| node.named_child(1));
            let rhs_is_str = right.is_some_and(is_string_literal_node);
            let rust_str_append = tag == "rust"
                && op == "+="
                && (rhs_is_str
                    || right.is_some_and(|r| node_text(r, src).trim_start().starts_with('&')));

            let mut emit_aug = |rep: &str, desc: &str| {
                out.push(AstCandidate {
                    group_priority: 5,
                    line: op_node.start_position().row + 1,
                    start_byte: op_node.start_byte(),
                    end_byte: op_node.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            };

            match op {
                "+=" if !rhs_is_str
                    && !rust_str_append
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
                {
                    emit_aug("-=", "AugAdd -> AugSub");
                    emit_aug("=", "AugAdd -> Assign");
                }
                "-=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                    emit_aug("+=", "AugSub -> AugAdd");
                    emit_aug("=", "AugSub -> Assign");
                }
                "*=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                    if tag == "python" {
                        emit_aug("//=", "AugMult -> AugFloorDiv");
                    } else {
                        emit_aug("/=", "AugMult -> AugDiv");
                    }
                    emit_aug("=", "AugMult -> Assign");
                }
                "/=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                    emit_aug("*=", "AugDiv -> AugMult");
                }
                "//=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                    emit_aug("*=", "AugFloorDiv -> AugMult");
                }
                "|=" => {
                    emit_aug("&=", "AugBitOr -> AugBitAnd");
                    emit_aug("=", "AugBitOr -> Assign");
                }
                "&=" => {
                    emit_aug("|=", "AugBitAnd -> AugBitOr");
                    emit_aug("=", "AugBitAnd -> Assign");
                }
                "<<=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                    emit_aug(">>=", "AugShl -> AugShr");
                }
                ">>=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                    emit_aug("<<=", "AugShr -> AugShl");
                }
                _ => {}
            }
        }

        // --------------------------------------------------------------------
        // GROUP 6: UOI — Unary, Boolean & Loop-Safe Control (74.5%)
        // --------------------------------------------------------------------
        // 6a. Remove `!` / `not` anywhere; `-x` -> `x` (skip numeric literals)
        if matches!(
            kind,
            "not_operator" | "unary_operator" | "unary_expression" | "prefix_unary_expression"
        ) && let Some(op_node) = find_operator_token_child(node, src, &["!", "not", "-"])
        {
            let op = node_text(op_node, src).trim();
            let operand = node
                .child_by_field_name("argument")
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| node.named_child(0));
            if let Some(inner) = operand {
                let inner_txt = node_text(inner, src).trim();
                if matches!(op, "!" | "not") && !inner_txt.is_empty() {
                    out.push(AstCandidate {
                        group_priority: 6,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: inner_txt.to_string(),
                        desc: "UOI -> RemoveNot".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                } else if op == "-"
                    && !matches!(
                        inner.kind(),
                        "integer"
                            | "float"
                            | "number"
                            | "integer_literal"
                            | "float_literal"
                            | "int_literal"
                            | "number_literal"
                            | "decimal_integer_literal"
                            | "real_literal"
                    )
                    && !inner_txt.is_empty()
                {
                    out.push(AstCandidate {
                        group_priority: 6,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: inner_txt.to_string(),
                        desc: "UOI -> DropNegate".to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            }
        }

        // 6b. Standalone boolean literals `true` <-> `false` (`True` <-> `False`)
        if matches!(kind, "true" | "false" | "boolean_literal") {
            let txt = node_text(node, src).trim();
            let swapped = match txt {
                "True" => Some(("False", "bool: True -> False")),
                "False" => Some(("True", "bool: False -> True")),
                "true" => Some(("false", "bool: true -> false")),
                "false" => Some(("true", "bool: false -> true")),
                _ => None,
            };
            if let Some((rep, desc)) = swapped {
                out.push(AstCandidate {
                    group_priority: 6,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            }
        }

        // 6c. Ternary / conditional expression (`c ? a : b` or Python `a if c else b`) -> `a` / `b`
        if matches!(kind, "ternary_expression" | "conditional_expression") {
            let (branch_a, branch_b) = if tag == "python" {
                (node.named_child(0), node.named_child(2))
            } else {
                (
                    node.child_by_field_name("consequence")
                        .or_else(|| node.named_child(1)),
                    node.child_by_field_name("alternative")
                        .or_else(|| node.named_child(2)),
                )
            };
            if let Some(a) = branch_a {
                let at = node_text(a, src).trim();
                if !at.is_empty() {
                    out.push(AstCandidate {
                        group_priority: 6,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: at.to_string(),
                        desc: "Ternary -> ThenBranch".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
            }
            if let Some(b) = branch_b {
                let bt = node_text(b, src).trim();
                if !bt.is_empty() {
                    out.push(AstCandidate {
                        group_priority: 6,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: bt.to_string(),
                        desc: "Ternary -> ElseBranch".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
            }
        }

        // 6d. Loop-safe `continue` -> `break` and `break` -> `continue` (promoted to priority 3)
        if matches!(kind, "continue_statement" | "continue_expression")
            && !is_labeled_or_valued_jump(node, src, tag)
            && nearest_breakable_ancestor(node).is_some()
        {
            let full = node_text(node, src);
            if let Some(rel) = full.find("continue") {
                out.push(AstCandidate {
                    group_priority: 3,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte() + rel,
                    end_byte: node.start_byte() + rel + "continue".len(),
                    replacement: "break".to_string(),
                    desc: "Continue -> Break".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }
        if matches!(kind, "break_statement" | "break_expression")
            && !is_labeled_or_valued_jump(node, src, tag)
            && let Some(anc) = nearest_breakable_ancestor(node)
            && is_finite_for_loop(anc, src, tag)
        {
            let full = node_text(node, src);
            if let Some(rel) = full.find("break") {
                out.push(AstCandidate {
                    group_priority: 3,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte() + rel,
                    end_byte: node.start_byte() + rel + "break".len(),
                    replacement: "continue".to_string(),
                    desc: "Break -> Continue".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_candidates_from_ast(
            ch,
            root,
            src,
            tag,
            start_line,
            end_line,
            arid,
            go_stats_cache,
            out,
        );
    }
}

// ============================================================================
// Deterministic Stratified 1-Per-Line Round-Robin Selector (Google TSE'21)
// ============================================================================

/// Orders indices `0..n` deterministically with stratified spatial spread
/// (first, last, midpoint, quarters, ...) so even small budgets cover top-to-bottom of long functions.
fn stratified_order(n: usize) -> Vec<usize> {
    if n <= 1 {
        return (0..n).collect();
    }
    let mut result = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    let mut queue = std::collections::VecDeque::new();

    visited[0] = true;
    result.push(0);
    if n > 1 {
        visited[n - 1] = true;
        result.push(n - 1);
        queue.push_back((0usize, n - 1));
    }
    while let Some((lo, hi)) = queue.pop_front() {
        if hi <= lo + 1 {
            continue;
        }
        let mid = lo + (hi - lo) / 2;
        if !visited[mid] {
            visited[mid] = true;
            result.push(mid);
            queue.push_back((lo, mid));
            queue.push_back((mid, hi));
        }
    }
    for (i, &seen) in visited.iter().enumerate() {
        if !seen {
            result.push(i);
        }
    }
    result
}

fn select_round_robin_candidates(
    candidates: Vec<AstCandidate>,
    max_mutants: usize,
) -> Vec<AstCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }

    // Deduplicate identical byte edits keeping highest priority (lowest group_priority).
    let mut dedup: HashMap<(usize, usize, String), AstCandidate> = HashMap::new();
    for c in candidates {
        let key = (c.start_byte, c.end_byte, c.replacement.clone());
        match dedup.get(&key) {
            Some(prev) if prev.group_priority <= c.group_priority => {}
            _ => {
                dedup.insert(key, c);
            }
        }
    }

    let mut groups: [Vec<AstCandidate>; 6] = Default::default();
    for c in dedup.into_values() {
        let idx = c.group_priority.saturating_sub(1).min(5) as usize;
        groups[idx].push(c);
    }

    // Sort each group deterministically by (line, start_byte, desc), then reorder in stratified line order.
    let mut group_queues: [std::collections::VecDeque<AstCandidate>; 6] = Default::default();
    for (g_idx, g) in groups.iter_mut().enumerate() {
        g.sort_by(|a, b| {
            (a.line, a.start_byte, &a.desc).cmp(&(b.line, b.start_byte, &b.desc))
        });
        let order = stratified_order(g.len());
        let mut slots: Vec<Option<AstCandidate>> = g.drain(..).map(Some).collect();
        for i in order {
            if let Some(item) = slots[i].take() {
                group_queues[g_idx].push_back(item);
            }
        }
    }

    let total_queued: usize = group_queues.iter().map(std::collections::VecDeque::len).sum();
    let cap = max_mutants.min(total_queued);
    let mut chosen: Vec<AstCandidate> = Vec::with_capacity(cap);
    let mut used_lines: HashSet<usize> = HashSet::new();
    let mut deferred_same_line: [std::collections::VecDeque<AstCandidate>; 6] = Default::default();

    // Pass A: 1-per-line first, Round-Robin across productivity-ordered groups (1 -> 6)
    loop {
        if chosen.len() >= max_mutants {
            break;
        }
        let mut progressed = false;
        for g_idx in 0..6 {
            if chosen.len() >= max_mutants {
                break;
            }
            while let Some(cand) = group_queues[g_idx].pop_front() {
                if used_lines.insert(cand.line) {
                    chosen.push(cand);
                    progressed = true;
                    break;
                } else {
                    deferred_same_line[g_idx].push_back(cand);
                }
            }
        }
        if !progressed {
            break;
        }
    }

    // Pass B: Secondary backfill on already-covered lines (Round-Robin across groups 1 -> 6)
    if chosen.len() < max_mutants {
        loop {
            if chosen.len() >= max_mutants {
                break;
            }
            let mut progressed = false;
            for queue in &mut deferred_same_line {
                if chosen.len() >= max_mutants {
                    break;
                }
                if let Some(cand) = queue.pop_front() {
                    chosen.push(cand);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    chosen.sort_by(|a, b| {
        (a.line, a.start_byte, a.group_priority, &a.desc).cmp(&(
            b.line,
            b.start_byte,
            b.group_priority,
            &b.desc,
        ))
    });
    chosen
}

// ============================================================================
// Public Entrypoints
// ============================================================================

/// Generate 6-Group Google TSE'21 Productivity-Ordered AST Mutants across 9 languages.
pub(crate) fn collect_mutants_for_target(
    source_code: &str,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_with_context(
        source_code,
        None,
        None,
        start_line,
        end_line,
        max_mutants,
    )
}

/// Context-aware Tree-sitter AST mutant generator with 2-pass arid-node filtering,
/// compile-safety guards, digraph/CRLF/UTF-8 preservation, and deterministic `1-per-line` Round-Robin.
pub(crate) fn collect_mutants_for_target_with_context(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_with_lines(
        source_code,
        rel_path,
        lang,
        start_line,
        end_line,
        max_mutants,
        None,
    )
}

/// Same as `collect_mutants_for_target_with_context`, with an optional `allowed_lines` hunk filter
/// applied BEFORE round-robin selection so mutation budget concentrates on changed lines only.
pub(crate) fn collect_mutants_for_target_with_lines(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
    allowed_lines: Option<&HashSet<usize>>,
) -> Vec<MutantSpec> {
    if max_mutants == 0 || source_code.is_empty() {
        return Vec::new();
    }
    let tag = infer_language_tag(source_code, rel_path, lang);
    let Some((ts_lang, resolved_tag)) =
        crate::ts_parser::select_ts_language(rel_path.unwrap_or(""), tag)
    else {
        return Vec::new();
    };
    let Some(tree) = crate::ts_parser::with_ts_parser(&ts_lang, |parser| {
        parser.parse(source_code, None)
    })
    .flatten() else {
        return Vec::new();
    };

    let root = tree.root_node();
    let arid = build_arid_node_set(root, source_code, resolved_tag);
    let mut go_stats_cache: HashMap<usize, GoScopeStats> = HashMap::new();
    let mut raw_candidates = Vec::new();
    collect_candidates_from_ast(
        root,
        root,
        source_code,
        resolved_tag,
        start_line.max(1),
        end_line.max(start_line.max(1)),
        &arid,
        &mut go_stats_cache,
        &mut raw_candidates,
    );
    if let Some(lines) = allowed_lines {
        raw_candidates.retain(|c| lines.contains(&c.line));
    }

    let chosen = select_round_robin_candidates(raw_candidates, max_mutants);
    let mut mutants = Vec::with_capacity(chosen.len());
    for (idx, c) in chosen.into_iter().enumerate() {
        let Some(mutated_source) =
            apply_guarded_replacement(source_code, c.start_byte, c.end_byte, &c.replacement)
        else {
            continue;
        };
        if mutated_source == source_code {
            continue;
        }
        let orig_line = line_slice_for_byte(source_code, c.start_byte).trim().to_string();
        let mut_line = line_slice_for_byte(&mutated_source, c.start_byte).trim().to_string();
        mutants.push(MutantSpec {
            mutant_id: idx + 1,
            persona: c.persona.to_string(),
            line: c.line,
            mutation: c.desc,
            original_line: orig_line,
            mutated_line: mut_line,
            mutated_source,
        });
    }
    mutants
}
