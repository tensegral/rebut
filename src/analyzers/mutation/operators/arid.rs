//! 2-Pass Arid-Node Filter (Google TSE'21 Eq. 1: Top-Down + Bottom-Up).

use crate::foundation::ts_lang::node_text_str as node_text;
use std::collections::HashSet;
use tree_sitter::Node;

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
pub(super) fn build_arid_node_set(root: Node<'_>, src: &str, tag: &str) -> HashSet<usize> {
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

