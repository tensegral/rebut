//! Core-4 Tree-sitter AST signature arity & eligibility helpers for `CALLER_SIGNATURE_BREAKAGE`.

use crate::foundation::ts_lang::{node_text, select_ts_language, with_ts_parser};
use crate::foundation::types::FunctionSpan;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy)]
pub(super) struct ParsedSigArity {
    pub min_arity: usize,
    pub max_arity: usize,
}

pub(super) fn caller_lang_family(lang: &str) -> &'static str {
    match lang {
        "typescript" | "javascript" => "js_ts",
        "python" => "python",
        "rust" => "rust",
        "go" => "go",
        _ => "other",
    }
}

/// Returns `true` when `fn_span` is a top-level public free function (excluding methods,
/// Python `@overload` stubs, nested indented Python inner functions, and common trait/test names).
pub(super) fn is_public_free_function(fn_span: &FunctionSpan, lang: &str) -> bool {
    if fn_span.name.contains('.') || fn_span.name.contains("::") {
        return false;
    }
    let sig_t = fn_span.signature.trim();
    if sig_t.contains("(self")
        || sig_t.contains("(&self")
        || sig_t.contains("(&mut self")
        || sig_t.contains("(mut self")
        || sig_t.contains("(cls")
    {
        return false;
    }
    if lang == "python" {
        // Skip nested indented inner functions (top-level defs start at column 0) and `@overload` stubs.
        if let Some(first_line) = fn_span.source.lines().next()
            && first_line.starts_with([' ', '\t'])
        {
            return false;
        }
        for line in fn_span.source.lines().take(6) {
            let t = line.trim();
            if t == "@overload" || t.ends_with(".overload") || t.starts_with("@overload(") {
                return false;
            }
            if t.starts_with("def ") || t.starts_with("async def ") {
                break;
            }
        }
    }
    let short = fn_span.name.as_str();
    if short.len() < 4
        || short.starts_with("test_")
        || matches!(
            short,
            "main"
                | "drop"
                | "default"
                | "clone"
                | "from"
                | "into"
                | "new"
                | "fmt"
                | "eq"
                | "ne"
                | "cmp"
                | "partial_cmp"
                | "hash"
                | "serialize"
                | "deserialize"
        )
    {
        return false;
    }
    match lang {
        "rust" => {
            sig_t.starts_with("pub ")
                || sig_t.starts_with("pub(")
                || sig_t.starts_with("pub async ")
        }
        "python" => !short.starts_with('_'),
        "go" => short.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
        "typescript" | "javascript" => sig_t.starts_with("export "),
        _ => false,
    }
}

fn find_first_fn_params_node<'a>(node: Node<'a>, grammar_tag: &str) -> Option<Node<'a>> {
    let want_fn = match grammar_tag {
        "python" => node.kind() == "function_definition",
        "rust" => node.kind() == "function_item",
        "go" => node.kind() == "function_declaration",
        "typescript" | "tsx" | "javascript" => matches!(
            node.kind(),
            "function_declaration"
                | "generator_function_declaration"
                | "arrow_function"
                | "function_expression"
        ),
        _ => false,
    };
    if want_fn {
        return node.child_by_field_name("parameters");
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if let Some(found) = find_first_fn_params_node(ch, grammar_tag) {
            return Some(found);
        }
    }
    None
}

/// Computes `(ParsedSigArity, sig_span_rel_end_row)` via Tree-sitter AST:
/// - Python: handles typed splats (`*args: T`, `**kwargs: Any`) inside `typed_parameter`, skips `self`/`cls`.
/// - TS/JS: handles `?` optional params, defaults, `...rest`, and skips compile-time `this: T` param.
/// - Rust: skips `self_parameter`.
/// - Go: handles grouped parameter names (`a, b int`) and variadic `...T`.
pub(super) fn parse_fn_arity_and_sig_lines_ast(
    fn_span: &FunctionSpan,
    rel_path: &str,
    lang: &str,
) -> Option<(ParsedSigArity, usize)> {
    let (ts_lang, grammar_tag) = select_ts_language(rel_path, lang)?;
    let tree = with_ts_parser(&ts_lang, |p| p.parse(&fn_span.source, None)).flatten()?;
    let params = find_first_fn_params_node(tree.root_node(), grammar_tag)?;
    let sig_rel_end = params.end_position().row;
    let src = fn_span.source.as_bytes();

    let mut min_arity = 0usize;
    let mut param_count = 0usize;
    let mut is_variadic = false;
    let mut c = params.walk();

    match grammar_tag {
        "python" => {
            for ch in params.named_children(&mut c) {
                match ch.kind() {
                    "list_splat_pattern" | "dictionary_splat_pattern" => is_variadic = true,
                    "positional_separator" | "keyword_separator" => {}
                    "default_parameter" | "typed_default_parameter" => param_count += 1,
                    "typed_parameter" => {
                        let has_splat = ch.named_children(&mut ch.walk()).any(|n| {
                            matches!(n.kind(), "list_splat_pattern" | "dictionary_splat_pattern")
                        });
                        if has_splat {
                            is_variadic = true;
                            continue;
                        }
                        let txt = node_text(ch, src).trim();
                        if txt.starts_with("self:")
                            || txt.starts_with("cls:")
                            || matches!(txt, "self" | "cls")
                        {
                            continue;
                        }
                        min_arity += 1;
                        param_count += 1;
                    }
                    "identifier" => {
                        let txt = node_text(ch, src).trim();
                        if matches!(txt, "self" | "cls") {
                            continue;
                        }
                        min_arity += 1;
                        param_count += 1;
                    }
                    _ => {}
                }
            }
        }
        "typescript" | "tsx" => {
            for ch in params.named_children(&mut c) {
                match ch.kind() {
                    "rest_pattern" => is_variadic = true,
                    "optional_parameter" | "assignment_pattern" => param_count += 1,
                    "required_parameter" => {
                        let has_rest = ch
                            .named_children(&mut ch.walk())
                            .any(|n| n.kind() == "rest_pattern");
                        if has_rest {
                            is_variadic = true;
                            continue;
                        }
                        // TypeScript compile-time `this: Ctx` parameter is NOT passed by callers!
                        if ch
                            .child_by_field_name("pattern")
                            .is_some_and(|p| node_text(p, src).trim() == "this")
                        {
                            continue;
                        }
                        let has_default = ch.child_by_field_name("value").is_some();
                        if !has_default {
                            min_arity += 1;
                        }
                        param_count += 1;
                    }
                    "identifier" | "object_pattern" | "array_pattern" => {
                        if node_text(ch, src).trim() == "this" {
                            continue;
                        }
                        min_arity += 1;
                        param_count += 1;
                    }
                    _ => {}
                }
            }
        }
        "javascript" => {
            // Plain JavaScript allows omitting trailing arguments (`undefined` at runtime),
            // so `min_arity` stays `0` while `max_arity` still catches excess arguments.
            for ch in params.named_children(&mut c) {
                match ch.kind() {
                    "rest_pattern" => is_variadic = true,
                    "assignment_pattern" | "identifier" | "object_pattern" | "array_pattern"
                        if node_text(ch, src).trim() != "this" =>
                    {
                        param_count += 1;
                    }
                    _ => {}
                }
            }
        }
        "rust" => {
            for ch in params.named_children(&mut c) {
                if ch.kind() == "self_parameter" {
                    continue;
                }
                if ch.kind() == "parameter" {
                    min_arity += 1;
                    param_count += 1;
                }
            }
        }
        "go" => {
            for ch in params.named_children(&mut c) {
                match ch.kind() {
                    "variadic_parameter_declaration" => is_variadic = true,
                    "parameter_declaration" => {
                        let mut pc = ch.walk();
                        let name_cnt = ch
                            .named_children(&mut pc)
                            .filter(|n| n.kind() == "identifier")
                            .count()
                            .max(1);
                        min_arity += name_cnt;
                        param_count += name_cnt;
                    }
                    _ => {}
                }
            }
        }
        _ => return None,
    }

    let max_arity = if is_variadic { usize::MAX } else { param_count };
    Some((
        ParsedSigArity {
            min_arity,
            max_arity,
        },
        sig_rel_end,
    ))
}
