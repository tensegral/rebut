use crate::foundation::ts_lang::{
    infer_brace_ts_language_from_source, select_ts_language, with_ts_parser,
};
use tree_sitter::Node;

fn mask_bytes_preserving_newlines(out: &mut [u8], start: usize, end: usize) {
    let s = start.min(out.len());
    let e = end.min(out.len());
    for b in &mut out[s..e] {
        if *b != b'\n' && *b != b'\r' {
            *b = b' ';
        }
    }
}

fn node_contains_kind(node: Node<'_>, target_kind: &str) -> bool {
    if node.kind() == target_kind {
        return true;
    }
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if node_contains_kind(ch, target_kind) {
            return true;
        }
    }
    false
}

fn walk_mask_comments_only(node: Node<'_>, grammar_tag: &str, out: &mut [u8]) {
    if node.is_error() || node.is_missing() {
        return;
    }
    let kind = node.kind();
    if matches!(kind, "comment" | "line_comment" | "block_comment") {
        if !node.has_error() {
            mask_bytes_preserving_newlines(out, node.start_byte(), node.end_byte());
        }
        return;
    }
    // Mask standalone Python docstrings (`expression_statement` whose sole named child is a plain string)
    // while keeping all assigned/passed strings, syntax-error spans, and f-string interpolations intact.
    if grammar_tag == "python" && kind == "expression_statement" {
        let mut c = node.walk();
        let named: Vec<Node<'_>> = node.named_children(&mut c).collect();
        if named.len() == 1
            && named[0].kind() == "string"
            && !named[0].has_error()
            && !node_contains_kind(named[0], "interpolation")
        {
            mask_bytes_preserving_newlines(out, named[0].start_byte(), named[0].end_byte());
            return;
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_mask_comments_only(child, grammar_tag, out);
    }
}

/// Mode 1 AST masker: replaces comments (and standalone Python docstrings) with ASCII spaces
/// while preserving `\n`/`\r`, `1:1` byte offsets, all non-docstring string literals, function
/// headers, parameters, decorators, and syntax-error spans (fail-closed).
pub fn mask_comments_only_via_ast(content: &str, rel_path: &str, lang: &str) -> String {
    let eff_lang = if lang.trim().is_empty() && rel_path.trim().is_empty() {
        infer_brace_ts_language_from_source(content)
    } else {
        lang
    };
    let Some((ts_lang, grammar_tag)) = select_ts_language(rel_path, eff_lang) else {
        return content.to_string();
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(content, None)).flatten() else {
        return content.to_string();
    };
    let mut out = content.as_bytes().to_vec();
    walk_mask_comments_only(tree.root_node(), grammar_tag, &mut out);
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

fn walk_mask_comments_and_strings(node: Node<'_>, grammar_tag: &str, out: &mut [u8]) {
    if node.is_error() || node.is_missing() {
        return;
    }
    let kind = node.kind();
    if matches!(kind, "comment" | "line_comment" | "block_comment") {
        if !node.has_error() {
            mask_bytes_preserving_newlines(out, node.start_byte(), node.end_byte());
        }
        return;
    }
    // Python f-strings: mask clean literal pieces/quotes while descending into `{ ... }` interpolations;
    // fail-open on unclosed/syntax-error string literals so malformed strings never blank later code.
    if grammar_tag == "python" && kind == "string" {
        if node_contains_kind(node, "interpolation") {
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
            let outer_broken = children
                .iter()
                .any(|ch| ch.kind() != "interpolation" && (ch.is_error() || ch.is_missing() || ch.has_error()));
            if !outer_broken {
                for child in children {
                    if child.kind() == "interpolation" {
                        walk_mask_comments_and_strings(child, grammar_tag, out);
                    } else if !child.is_error() && !child.is_missing() && !child.has_error() {
                        mask_bytes_preserving_newlines(out, child.start_byte(), child.end_byte());
                    }
                }
            }
        } else if !node.has_error() {
            mask_bytes_preserving_newlines(out, node.start_byte(), node.end_byte());
        }
        return;
    }
    // JS/TS template strings: mask clean template text/backticks while descending into `${ ... }` substitutions.
    if matches!(grammar_tag, "typescript" | "tsx" | "javascript") && kind == "template_string" {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        let outer_broken = children.iter().any(|ch| {
            ch.kind() != "template_substitution" && (ch.is_error() || ch.is_missing() || ch.has_error())
        });
        if !outer_broken {
            for child in children {
                if child.kind() == "template_substitution" {
                    walk_mask_comments_and_strings(child, grammar_tag, out);
                } else if !child.is_error() && !child.is_missing() && !child.has_error() {
                    mask_bytes_preserving_newlines(out, child.start_byte(), child.end_byte());
                }
            }
        }
        return;
    }
    if matches!(
        kind,
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "char_literal"
            | "character_literal"
            | "byte_literal"
            | "byte_string_literal"
            | "raw_byte_string_literal"
            | "c_string_literal"
            | "raw_c_string_literal"
            | "interpreted_string_literal"
            | "rune_literal"
            | "regex"
    ) {
        if !node.has_error() {
            mask_bytes_preserving_newlines(out, node.start_byte(), node.end_byte());
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_mask_comments_and_strings(child, grammar_tag, out);
    }
}

/// Mode 2 AST masker: replaces comments and string/char/template literals with ASCII spaces
/// while descending into Python `interpolation` and JS/TS `template_substitution` expressions.
/// Preserves `\n`/`\r`, `1:1` byte offsets, function headers/params/decorators, and syntax-error spans.
pub fn mask_comments_and_strings_via_ast(content: &str, rel_path: &str, lang: &str) -> String {
    let eff_lang = if lang.trim().is_empty() && rel_path.trim().is_empty() {
        infer_brace_ts_language_from_source(content)
    } else {
        lang
    };
    let Some((ts_lang, grammar_tag)) = select_ts_language(rel_path, eff_lang) else {
        return content.to_string();
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(content, None)).flatten() else {
        return content.to_string();
    };
    let mut out = content.as_bytes().to_vec();
    walk_mask_comments_and_strings(tree.root_node(), grammar_tag, &mut out);
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

/// Convenience wrapper over [`mask_comments_and_strings_via_ast`] returning `1:1` line-aligned strings.
pub fn mask_source_lines_via_ast(content: &str, rel_path: &str, lang: &str) -> Vec<String> {
    mask_comments_and_strings_via_ast(content, rel_path, lang)
        .lines()
        .map(ToString::to_string)
        .collect()
}

fn mark_range(flags: &mut [bool], start: usize, end: usize) {
    let s = start.min(flags.len());
    let e = end.min(flags.len());
    if s < e {
        flags[s..e].fill(true);
    }
}

fn mark_non_executable_ast_nodes(node: Node<'_>, flags: &mut [bool]) {
    let kind = node.kind();

    if matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "char_literal"
            | "character_literal"
            | "byte_literal"
            | "byte_string_literal"
            | "raw_byte_string_literal"
            | "c_string_literal"
            | "raw_c_string_literal"
            | "interpreted_string_literal"
            | "rune_literal"
            | "template_string"
            | "regex"
            | "decorator"
            | "attribute_item"
            | "inner_attribute_item"
            | "type_parameters"
            | "type_arguments"
            | "type_parameter_list"
            | "type_argument_list"
            | "type_annotation"
            | "opting_type_annotation"
            | "type_predicate_annotation"
            | "asserts_annotation"
            | "type_alias_declaration"
            | "interface_declaration"
            | "lifetime"
            | "where_clause"
            | "parameters"
            | "formal_parameters"
            | "parameter_list"
            | "closure_parameters"
    ) {
        mark_range(flags, node.start_byte(), node.end_byte());
        return;
    }

    // Mask Core-4 function & lambda signature headers (everything before `body`)
    if matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "closure_expression"
    ) && let Some(body) = node.child_by_field_name("body")
    {
        mark_range(flags, node.start_byte(), body.start_byte());
        mark_non_executable_ast_nodes(body, flags);
        return;
    }

    for field_name in ["return_type", "result"] {
        if let Some(rt) = node.child_by_field_name(field_name) {
            mark_range(flags, rt.start_byte(), rt.end_byte());
        }
    }
    if matches!(
        kind,
        "let_declaration"
            | "variable_declarator"
            | "variable_declaration"
            | "short_var_declaration"
            | "var_spec"
            | "assignment"
            | "typed_parameter"
            | "typed_default_parameter"
            | "parameter_declaration"
            | "parameter"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
    ) && let Some(ty) = node.child_by_field_name("type")
    {
        mark_range(flags, ty.start_byte(), ty.end_byte());
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        mark_non_executable_ast_nodes(child, flags);
    }
}

/// Mode 3 AST masker (exclusively for mutation operator placement): builds a byte-level mask
/// (`true` = non-executable syntax like comments, strings, types, signatures, and parameters).
pub fn build_ast_masked_byte_flags(
    content: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
) -> Option<Vec<bool>> {
    let inferred_lang = lang
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| infer_brace_ts_language_from_source(content));
    let (ts_lang, _) = select_ts_language(rel_path.unwrap_or(""), inferred_lang)?;
    let tree = with_ts_parser(&ts_lang, |parser| parser.parse(content, None)).flatten()?;
    let mut flags = vec![false; content.len()];
    mark_non_executable_ast_nodes(tree.root_node(), &mut flags);
    Some(flags)
}
