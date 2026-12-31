//! Stateless Core-4 brace-language docstring, call-symbol, and route-handler extractors.
//! Strictly one-way dependency: `brace -> routes` (never calls back into `brace`).

use super::common::{record_call_symbol, unwrap_paren_expr};
use crate::foundation::ts_lang::node_text_str as node_text;
use tree_sitter::Node;

/// Extracts contiguous doc comments (`///`, `//!`, `//`, `/** ... */`, `/* ... */`) immediately
/// preceding `sig_start_idx` in brace-delimited languages, skipping intermediate attributes.
pub fn extract_brace_docstring(lines: &[&str], sig_start_idx: usize) -> String {
    let mut cursor = sig_start_idx;

    while cursor > 0 {
        let prev = lines[cursor - 1].trim();
        if prev.starts_with("#[")
            || prev.starts_with('@')
            || (prev.starts_with('[') && prev.ends_with(']') && !prev.starts_with("/*"))
        {
            cursor -= 1;
            continue;
        }
        if (prev.ends_with(")]") || prev.ends_with(']'))
            && !prev.starts_with("//")
            && !prev.ends_with("*/")
        {
            let min_attr = cursor.saturating_sub(10);
            let mut probe = cursor - 1;
            let mut attr_start = None;
            while probe >= min_attr {
                let pt = lines[probe].trim();
                if pt.starts_with("#[") || pt.starts_with('[') {
                    attr_start = Some(probe);
                    break;
                }
                if pt.ends_with(';') || pt.ends_with('{') || pt.ends_with('}') || probe == 0 {
                    break;
                }
                probe -= 1;
            }
            if let Some(a_start) = attr_start {
                cursor = a_start;
                continue;
            }
        }
        break;
    }

    if cursor == 0 {
        return String::new();
    }

    let top_prev = lines[cursor - 1].trim();
    if top_prev.starts_with("//") {
        let mut rev_lines = Vec::new();
        let mut i = cursor;
        while i > 0 {
            let t = lines[i - 1].trim();
            if let Some(rest) = t
                .strip_prefix("///")
                .or_else(|| t.strip_prefix("//!"))
                .or_else(|| t.strip_prefix("//"))
            {
                let cleaned_trim = rest.trim();
                if !cleaned_trim.is_empty() {
                    rev_lines.push(cleaned_trim.to_string());
                }
                i -= 1;
            } else {
                break;
            }
        }
        rev_lines.reverse();
        return rev_lines.join(" ");
    }

    if top_prev.ends_with("*/") {
        let min_i = cursor.saturating_sub(60);
        let mut i = cursor;
        let mut block_start = None;
        while i > min_i {
            i -= 1;
            if lines[i].contains("/*") {
                block_start = Some(i);
                break;
            }
        }
        if let Some(b_start) = block_start
            && lines[b_start].trim().starts_with("/*")
        {
            let mut parts = Vec::new();
            for &b_line in &lines[b_start..cursor] {
                let mut s = b_line.trim();
                if let Some(pos) = s.find("/*") {
                    s = &s[pos + 2..];
                    s = s.trim_start_matches('*');
                }
                if let Some(end_pos) = s.rfind("*/") {
                    s = &s[..end_pos];
                }
                s = s.trim().trim_start_matches('*').trim();
                if !s.is_empty() {
                    parts.push(s.to_string());
                }
            }
            return parts.join(" ");
        }
    }

    String::new()
}

pub(super) fn extract_scoped_call_name(scoped_text: &str, preserve_module_prefix: bool) -> String {
    let stripped = scoped_text
        .trim()
        .trim_start_matches("::")
        .strip_prefix("crate::")
        .or_else(|| scoped_text.trim().strip_prefix("self::"))
        .or_else(|| scoped_text.trim().strip_prefix("super::"))
        .unwrap_or_else(|| scoped_text.trim());

    if preserve_module_prefix {
        let first_seg = stripped.split("::").next().unwrap_or("");
        if first_seg.starts_with(|c: char| c.is_ascii_lowercase()) && stripped.contains("::") {
            if first_seg == "std" {
                return stripped.rsplit("::").next().unwrap_or(stripped).to_string();
            }
            return stripped.replace("::", ".");
        }
    }
    stripped.rsplit("::").next().unwrap_or(stripped).to_string()
}

pub(super) fn extract_brace_call_symbol(
    call_node: Node<'_>,
    src: &str,
    grammar_tag: &str,
) -> Option<String> {
    match call_node.kind() {
        "call_expression" => {
            let fn_node = call_node.child_by_field_name("function")?;
            match fn_node.kind() {
                "identifier" | "type_identifier" => Some(node_text(fn_node, src).to_string()),
                "field_expression" => {
                    let field = fn_node.child_by_field_name("field")?;
                    Some(node_text(field, src).to_string())
                }
                "selector_expression" => {
                    let field = fn_node.child_by_field_name("field")?;
                    let field_txt = node_text(field, src);
                    if let Some(op) = fn_node.child_by_field_name("operand")
                        && op.kind() == "identifier"
                    {
                        let op_txt = node_text(op, src);
                        if !op_txt.is_empty() && !matches!(op_txt, "this" | "self" | "fmt" | "log")
                        {
                            return Some(format!("{}.{}", op_txt, field_txt));
                        }
                    }
                    Some(field_txt.to_string())
                }
                "member_expression" => {
                    let prop = fn_node.child_by_field_name("property")?;
                    let prop_txt = node_text(prop, src);
                    if let Some(obj) = fn_node.child_by_field_name("object")
                        && obj.kind() == "identifier"
                    {
                        let obj_txt = node_text(obj, src);
                        if !matches!(obj_txt, "this" | "self" | "console" | "Math") {
                            return Some(format!("{}.{}", obj_txt, prop_txt));
                        }
                    }
                    Some(prop_txt.to_string())
                }
                "scoped_identifier" => Some(extract_scoped_call_name(
                    node_text(fn_node, src),
                    grammar_tag == "rust",
                )),
                "generic_function" => {
                    let inner = fn_node.child_by_field_name("function")?;
                    Some(extract_scoped_call_name(
                        node_text(inner, src),
                        grammar_tag == "rust",
                    ))
                }
                _ => None,
            }
        }
        "new_expression" => {
            let ctor = call_node
                .child_by_field_name("constructor")
                .or_else(|| call_node.child_by_field_name("type"))?;
            Some(
                node_text(ctor, src)
                    .split('<')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
            )
        }
        _ => None,
    }
}

fn unquote_route_string(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        return Some(t[1..t.len() - 1].to_string());
    }
    None
}

pub(super) fn is_route_http_method_name(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "get" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "delete" | "del" => Some("DELETE"),
        "patch" => Some("PATCH"),
        "options" => Some("OPTIONS"),
        "head" => Some("HEAD"),
        "all" => Some("ALL"),
        "any" | "handle" | "handlefunc" => Some("ANY"),
        _ => None,
    }
}

pub(super) fn extract_route_call_info<'a>(
    call_node: Node<'a>,
    src: &str,
    grammar_tag: &str,
) -> Option<(&'static str, String, Vec<Node<'a>>)> {
    if call_node.kind() != "call_expression" {
        return None;
    }
    let fn_node = call_node.child_by_field_name("function")?;
    let args_node = call_node.child_by_field_name("arguments")?;
    let mut args = Vec::new();
    let mut ac = args_node.walk();
    for ch in args_node.named_children(&mut ac) {
        args.push(ch);
    }

    let (method_raw, receiver_opt) = match fn_node.kind() {
        "member_expression" => (
            fn_node
                .child_by_field_name("property")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("object"),
        ),
        "selector_expression" => (
            fn_node
                .child_by_field_name("field")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("operand"),
        ),
        "field_expression" => (
            fn_node
                .child_by_field_name("field")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("value"),
        ),
        "scoped_identifier" => {
            let full = node_text(fn_node, src);
            let tail = full.rsplit("::").next().unwrap_or(full);
            (tail, None)
        }
        _ => return None,
    };

    let method_lower = method_raw.trim().to_ascii_lowercase();
    if method_lower == "route" {
        let first = args.first()?;
        let path = unquote_route_string(node_text(*first, src))?;
        return Some(("ROUTE", path, args.into_iter().skip(1).collect()));
    }

    let http_method = is_route_http_method_name(&method_lower)?;
    if let Some(first) = args.first()
        && let Some(path) = unquote_route_string(node_text(*first, src))
        && (path.starts_with('/') || method_lower == "handlefunc" || method_lower == "handle")
    {
        return Some((http_method, path, args.into_iter().skip(1).collect()));
    }

    if matches!(grammar_tag, "typescript" | "tsx" | "javascript")
        && let Some(recv) = receiver_opt
        && recv.kind() == "call_expression"
        && let Some(recv_fn) = recv.child_by_field_name("function")
        && recv_fn.kind() == "member_expression"
        && recv_fn
            .child_by_field_name("property")
            .is_some_and(|p| node_text(p, src).eq_ignore_ascii_case("route"))
        && let Some(recv_args) = recv.child_by_field_name("arguments")
        && let Some(first_path_node) = recv_args.named_children(&mut recv_args.walk()).next()
        && let Some(path) = unquote_route_string(node_text(first_path_node, src))
    {
        return Some((http_method, path, args));
    }

    None
}

pub(super) fn extract_handler_ref_symbol(
    node: Node<'_>,
    src: &str,
    grammar_tag: &str,
) -> Option<String> {
    let unwrapped = unwrap_paren_expr(node);
    match unwrapped.kind() {
        "identifier" => {
            let txt = node_text(unwrapped, src).trim();
            if !txt.is_empty() && !matches!(txt, "null" | "undefined" | "nil" | "true" | "false")
            {
                Some(txt.to_string())
            } else {
                None
            }
        }
        "member_expression" => {
            let prop = unwrapped.child_by_field_name("property")?;
            let prop_txt = node_text(prop, src);
            if let Some(obj) = unwrapped.child_by_field_name("object")
                && obj.kind() == "identifier"
            {
                let obj_txt = node_text(obj, src);
                if !matches!(obj_txt, "this" | "self") {
                    return Some(format!("{}.{}", obj_txt, prop_txt));
                }
            }
            Some(prop_txt.to_string())
        }
        "selector_expression" => {
            let field = unwrapped.child_by_field_name("field")?;
            let field_txt = node_text(field, src);
            if let Some(op) = unwrapped.child_by_field_name("operand")
                && op.kind() == "identifier"
            {
                let op_txt = node_text(op, src);
                if !matches!(op_txt, "this" | "self") {
                    return Some(format!("{}.{}", op_txt, field_txt));
                }
            }
            Some(field_txt.to_string())
        }
        "scoped_identifier" => Some(extract_scoped_call_name(
            node_text(unwrapped, src),
            grammar_tag == "rust",
        )),
        _ => None,
    }
}

pub(super) fn collect_rust_route_arg_refs(
    node: Node<'_>,
    src: &str,
    grammar_tag: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if node.kind() == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            let tail = match fn_node.kind() {
                "identifier" => node_text(fn_node, src),
                "field_expression" => fn_node
                    .child_by_field_name("field")
                    .map(|f| node_text(f, src))
                    .unwrap_or(""),
                "scoped_identifier" => node_text(fn_node, src).rsplit("::").next().unwrap_or(""),
                _ => "",
            };
            if (is_route_http_method_name(tail).is_some() || tail == "to")
                && let Some(args_node) = node.child_by_field_name("arguments")
            {
                let mut ac = args_node.walk();
                for arg in args_node.named_children(&mut ac) {
                    if let Some(sym) = extract_handler_ref_symbol(arg, src, grammar_tag) {
                        record_call_symbol(&sym, true, calls, uses);
                    }
                }
            }
            if fn_node.kind() == "field_expression"
                && let Some(val) = fn_node.child_by_field_name("value")
            {
                collect_rust_route_arg_refs(val, src, grammar_tag, calls, uses);
            }
        }
        return;
    }
    if let Some(sym) = extract_handler_ref_symbol(node, src, grammar_tag) {
        record_call_symbol(&sym, true, calls, uses);
    }
}

pub(super) fn collect_rust_inline_route_handlers<'a>(
    node: Node<'a>,
    default_method: &'static str,
    src: &str,
    out: &mut Vec<(&'static str, Node<'a>, Node<'a>)>,
) {
    let unwrapped = unwrap_paren_expr(node);
    match unwrapped.kind() {
        "closure_expression" => {
            if let Some(body) = unwrapped.child_by_field_name("body") {
                out.push((default_method, unwrapped, body));
            }
        }
        "call_expression" => {
            if let Some(fn_node) = unwrapped.child_by_field_name("function") {
                let tail = match fn_node.kind() {
                    "identifier" => node_text(fn_node, src),
                    "field_expression" => fn_node
                        .child_by_field_name("field")
                        .map(|f| node_text(f, src))
                        .unwrap_or(""),
                    "scoped_identifier" => {
                        node_text(fn_node, src).rsplit("::").next().unwrap_or("")
                    }
                    _ => "",
                };
                let next_method = is_route_http_method_name(tail).unwrap_or(default_method);
                if fn_node.kind() == "field_expression"
                    && let Some(recv) = fn_node.child_by_field_name("value")
                {
                    collect_rust_inline_route_handlers(recv, default_method, src, out);
                }
                if let Some(args_node) = unwrapped.child_by_field_name("arguments") {
                    let mut ac = args_node.walk();
                    for arg in args_node.named_children(&mut ac) {
                        collect_rust_inline_route_handlers(arg, next_method, src, out);
                    }
                }
            }
        }
        _ => {}
    }
}
