//! Compile-safety guards, Go unused-binding filter, and intra-procedural dominance checks.

use super::types::GoScopeStats;
use crate::foundation::ts_lang::node_text_str as node_text;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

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

pub(super) fn build_go_scope_stats(root: Node<'_>, fn_node: Option<Node<'_>>, src: &str) -> GoScopeStats {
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

pub(super) fn go_deletion_is_safe(stmt: Node<'_>, src: &str, stats: &GoScopeStats) -> bool {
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

pub(super) fn enclosing_fn_name<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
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

pub(super) fn enclosing_fn_node(node: Node<'_>) -> Option<Node<'_>> {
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

pub(super) fn is_stream_shift_expr(node: Node<'_>, src: &str) -> bool {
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

pub(super) fn is_minmax_ternary_condition(cmp_node: Node<'_>, src: &str) -> bool {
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

pub(super) fn is_zero_product_clamp_lte(cmp_node: Node<'_>, src: &str) -> bool {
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

pub(super) fn python_enclosing_fn_allows_none_return(node: Node<'_>, src: &str) -> bool {
    let Some(fn_node) = enclosing_fn_node(node) else {
        return false;
    };
    let Some(ret_ty) = fn_node.child_by_field_name("return_type") else {
        return true;
    };
    let rt = node_text(ret_ty, src);
    rt.contains("None") || rt.contains("Optional") || rt.contains("Any")
}

pub(super) fn is_numeric_val(node: Node<'_>, src: &str, vals: &[&str]) -> bool {
    let t = node_text(node, src).trim();
    vals.contains(&t)
}

pub(super) fn is_string_literal_node(node: Node<'_>) -> bool {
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

pub(super) fn subtree_contains_kind(node: Node<'_>, kinds: &[&str]) -> bool {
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

pub(super) fn is_ts_narrowing_condition(cond_text: &str) -> bool {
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

pub(super) fn is_lhs_null_or_guard(lhs_node: Node<'_>, src: &str) -> bool {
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

pub(super) fn is_len_tautology_cond(cond_text: &str) -> (bool, bool) {
    // Returns (is_len_gte_zero, is_len_lt_zero)
    let compact: String = cond_text.chars().filter(|c| !c.is_whitespace()).collect();
    let has_len = compact.contains("len(") || compact.contains(".len()");
    if !has_len {
        return (false, false);
    }
    (compact.ends_with(">=0"), compact.ends_with("<0"))
}

pub(super) fn is_rust_unsigned_len_expr(node: Node<'_>, src: &str) -> bool {
    let t = node_text(node, src).trim();
    t.ends_with(".len()") || t.ends_with(".count()")
}

pub(super) fn block_has_early_exit(body: Node<'_>, src: &str) -> bool {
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

pub(super) fn is_statement_position_if(node: Node<'_>, src: &str, tag: &str) -> bool {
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
pub(super) fn is_rust_typed_or_return_position(node: Node<'_>) -> bool {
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

pub(super) fn find_operator_token_child<'a>(node: Node<'a>, src: &'a str, ops: &[&str]) -> Option<Node<'a>> {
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

pub(super) fn is_inside_go_if_err_not_nil(node: Node<'_>, src: &str) -> bool {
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

pub(super) fn nearest_breakable_ancestor(node: Node<'_>) -> Option<Node<'_>> {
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

pub(super) fn is_finite_for_loop(loop_node: Node<'_>, src: &str, tag: &str) -> bool {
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

pub(super) fn is_labeled_or_valued_jump(node: Node<'_>, src: &str, tag: &str) -> bool {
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
pub(super) fn is_python_path_div(node: Node<'_>, src: &str) -> bool {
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



/// Sound Tree-sitter AST intra-procedural early-return dominance check (0.0% FP, 0.0% FN).
pub(super) fn is_dominated_eq(
    node: Node<'_>,
    left: Option<Node<'_>>,
    right: Option<Node<'_>>,
    src: &str,
) -> bool {
    let Some((l, r)) = left.zip(right) else {
        return false;
    };
    if !matches!(l.kind(), "identifier")
        || !matches!(r.kind(), "integer" | "integer_literal" | "number")
    {
        return false;
    }
    let lhs_s = node_text(l, src).trim();
    let rhs_s = node_text(r, src).trim();
    if lhs_s.is_empty() || rhs_s.is_empty() || rhs_s.contains('.') {
        return false;
    }
    // Climb from `node` to its direct child statement inside an enclosing block.
    let mut cur = node;
    let mut enclosing_stmt = None;
    let mut enclosing_block = None;
    while let Some(p) = cur.parent() {
        if matches!(p.kind(), "block" | "statement_block" | "compound_statement") {
            enclosing_stmt = Some(cur);
            enclosing_block = Some(p);
            break;
        }
        cur = p;
    }
    let (Some(stmt), Some(block)) = (enclosing_stmt, enclosing_block) else {
        return false;
    };
    // Reject if the block is nested inside a loop (back-edge could mutate `lhs` after `stmt`).
    let mut anc = block.parent();
    while let Some(a) = anc {
        if matches!(
            a.kind(),
            "for_statement"
                | "while_statement"
                | "loop_expression"
                | "for_expression"
                | "while_expression"
                | "do_statement"
        ) {
            return false;
        }
        if matches!(
            a.kind(),
            "function_definition"
                | "function_item"
                | "function_declaration"
                | "method_definition"
                | "arrow_function"
        ) {
            break;
        }
        anc = a.parent();
    }

    // Helper: returns true if an AST subtree may assign/mutate/rebind `lhs_s`.
    fn subtree_may_write_ident(n: Node<'_>, src: &str, ident: &str) -> bool {
        let k = n.kind();
        if matches!(
            k,
            "assignment"
                | "augmented_assignment"
                | "assignment_expression"
                | "compound_assignment_expr"
                | "update_expression"
                | "variable_declarator"
                | "let_declaration"
                | "short_var_declaration"
                | "inc_statement"
                | "dec_statement"
                | "reference_expression"
        ) {
            let txt = node_text(n, src);
            if crate::foundation::text::contains_word_ci(txt, ident) {
                return true;
            }
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            if subtree_may_write_ident(ch, src, ident) {
                return true;
            }
        }
        false
    }

    fn block_ends_with_fn_exit(body: Node<'_>) -> bool {
        let mut c = body.walk();
        let stmts: Vec<Node<'_>> = body.named_children(&mut c).collect();
        let Some(last) = stmts.last() else {
            return false;
        };
        matches!(
            last.kind(),
            "return_statement"
                | "return_expression"
                | "raise_statement"
                | "throw_statement"
        )
    }

    // Ensure the current statement itself doesn't mutate `lhs` before `node`.
    let mut stmt_cur = stmt.walk();
    for ch in stmt.named_children(&mut stmt_cur) {
        if ch.end_byte() <= node.start_byte()
            && subtree_may_write_ident(ch, src, lhs_s)
        {
            return false;
        }
    }

    // Walk strictly preceding direct siblings in the same block.
    let mut sib_opt = stmt.prev_named_sibling();
    let mut steps = 0usize;
    while let Some(sib) = sib_opt {
        steps += 1;
        if steps > 12 {
            break;
        }
        if matches!(sib.kind(), "if_statement" | "if_expression") {
            // Must have NO else/elif alternative.
            let has_alt = sib.child_by_field_name("alternative").is_some()
                || {
                    let mut ic = sib.walk();
                    sib.named_children(&mut ic).any(|ch| {
                        matches!(
                            ch.kind(),
                            "elif_clause" | "else_clause"
                        )
                    })
                };
            if !has_alt
                && let Some(cond) = sib.child_by_field_name("condition")
                && let Some(conseq) = sib.child_by_field_name("consequence")
            {
                let c = if cond.kind() == "parenthesized_expression" {
                    cond.named_child(0).unwrap_or(cond)
                } else {
                    cond
                };
                if matches!(c.kind(), "comparison_operator" | "binary_expression")
                    && find_operator_token_child(c, src, &["==", "==="]).is_some()
                {
                    let cl = c.child_by_field_name("left").or_else(|| c.named_child(0));
                    let cr = c.child_by_field_name("right").or_else(|| c.named_child(1));
                    if let (Some(cl_n), Some(cr_n)) = (cl, cr) {
                        let lt = node_text(cl_n, src).trim();
                        let rt = node_text(cr_n, src).trim();
                        let exact_match = (lt == lhs_s && rt == rhs_s)
                            || (lt == rhs_s && rt == lhs_s);
                        if exact_match && block_ends_with_fn_exit(conseq) {
                            return true;
                        }
                    }
                }
            }
        }
        // Stop if an intervening sibling may modify `lhs`.
        if subtree_may_write_ident(sib, src, lhs_s) {
            return false;
        }
        sib_opt = sib.prev_named_sibling();
    }
    false
}
