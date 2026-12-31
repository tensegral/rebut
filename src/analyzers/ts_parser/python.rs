use super::common::{
    WalkCtx, byte_to_line_1based, collapse_whitespace, push_unique, record_call_symbol,
    trimmed_end_line_1based,
};
use crate::foundation::text::strip_python_string_prefix;
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use tree_sitter::Node;

fn strip_python_inline_comment_preserving_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<&[u8]> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(delim) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if i + delim.len() <= bytes.len() && &bytes[i..i + delim.len()] == delim {
                in_quote = None;
                i += delim.len();
                continue;
            }
            i += 1;
        } else {
            if b == b'#' {
                return &line[..i];
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                in_quote = Some(b"\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                in_quote = Some(b"'''");
                i += 3;
                continue;
            }
            if b == b'"' {
                in_quote = Some(b"\"");
                i += 1;
                continue;
            }
            if b == b'\'' {
                in_quote = Some(b"'");
                i += 1;
                continue;
            }
            i += 1;
        }
    }
    line
}

fn format_python_signature(
    src: &str,
    fn_node: Node<'_>,
    raw_name: &str,
    params_node: Option<Node<'_>>,
) -> String {
    let mut fn_cursor = fn_node.walk();
    let is_async = fn_node
        .children(&mut fn_cursor)
        .any(|ch| !ch.is_named() && node_text(ch, src) == "async");
    let prefix = if is_async { "async def" } else { "def" };

    let params_part = if let Some(pnode) = params_node {
        let s = pnode.start_byte().min(src.len());
        let e = pnode.end_byte().min(src.len());
        if e > s {
            let slice = &src[s..e];
            let inner = slice
                .strip_prefix('(')
                .and_then(|rest| rest.strip_suffix(')'))
                .unwrap_or(slice);
            let cleaned_lines: Vec<&str> = inner
                .lines()
                .map(|l| strip_python_inline_comment_preserving_quotes(l).trim())
                .filter(|l| !l.is_empty())
                .collect();
            cleaned_lines.join(" ").trim().to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let ret_part = fn_node
        .child_by_field_name("return_type")
        .map(|rt| {
            let raw = node_text(rt, src);
            let cleaned: Vec<&str> = raw
                .lines()
                .map(|l| strip_python_inline_comment_preserving_quotes(l).trim())
                .filter(|l| !l.is_empty())
                .collect();
            cleaned.join(" ").trim().to_string()
        })
        .filter(|s| !s.is_empty());

    match ret_part {
        Some(rt) => format!("{} {}({}) -> {}", prefix, raw_name, params_part, rt),
        None => format!("{} {}({})", prefix, raw_name, params_part),
    }
}

fn extract_python_docstring(src: &str, body_node: Node<'_>) -> (String, Option<(usize, usize)>) {
    let mut cursor = body_node.walk();
    let first_named = body_node.named_children(&mut cursor).next();
    let Some(stmt) = first_named else {
        return (String::new(), None);
    };
    if stmt.kind() != "expression_statement" {
        return (String::new(), None);
    }
    let mut inner_cursor = stmt.walk();
    let Some(str_node) = stmt.named_children(&mut inner_cursor).next() else {
        return (String::new(), None);
    };
    if str_node.kind() != "string" {
        return (String::new(), None);
    }
    let raw = node_text(str_node, src).trim();
    let no_prefix = strip_python_string_prefix(raw);
    let unquoted = if ((no_prefix.starts_with("\"\"\"") && no_prefix.ends_with("\"\"\""))
        || (no_prefix.starts_with("'''") && no_prefix.ends_with("'''")))
        && no_prefix.len() >= 6
    {
        &no_prefix[3..no_prefix.len() - 3]
    } else if ((no_prefix.starts_with('"') && no_prefix.ends_with('"'))
        || (no_prefix.starts_with('\'') && no_prefix.ends_with('\'')))
        && no_prefix.len() >= 2
    {
        &no_prefix[1..no_prefix.len() - 1]
    } else {
        no_prefix
    };
    let doc_lines: Vec<&str> = unquoted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    (doc_lines.join(" "), Some((stmt.start_byte(), stmt.end_byte())))
}

fn extract_python_callable_name(func_node: Node<'_>, src: &str) -> Option<String> {
    match func_node.kind() {
        "identifier" => Some(node_text(func_node, src).to_string()),
        "attribute" => {
            let mut parts_rev = Vec::new();
            let mut cur = func_node;
            loop {
                match cur.kind() {
                    "attribute" => {
                        let attr = cur.child_by_field_name("attribute")?;
                        parts_rev.push(node_text(attr, src));
                        cur = cur.child_by_field_name("object")?;
                    }
                    "identifier" => {
                        let root = node_text(cur, src);
                        if root != "self" {
                            parts_rev.push(root);
                        }
                        break;
                    }
                    "call" => break,
                    _ => break,
                }
            }
            if parts_rev.is_empty() {
                return None;
            }
            parts_rev.reverse();
            Some(parts_rev.join("."))
        }
        _ => None,
    }
}

fn is_ignored_python_type(sym: &str) -> bool {
    matches!(
        sym,
        "int"
            | "str"
            | "float"
            | "bool"
            | "bytes"
            | "bytearray"
            | "complex"
            | "object"
            | "None"
            | "Any"
            | "Optional"
            | "Union"
            | "List"
            | "Dict"
            | "Set"
            | "FrozenSet"
            | "Tuple"
            | "Sequence"
            | "Mapping"
            | "MutableMapping"
            | "Iterable"
            | "Iterator"
            | "Callable"
            | "Type"
            | "Literal"
            | "Annotated"
            | "Final"
            | "ClassVar"
            | "Self"
            | "Never"
            | "NoReturn"
            | "Awaitable"
            | "Coroutine"
            | "Generator"
            | "AsyncGenerator"
            | "list"
            | "dict"
            | "set"
            | "frozenset"
            | "tuple"
            | "type"
            | "callable"
            | "Depends"
    )
}

fn collect_python_type_uses(node: Node<'_>, src: &str, uses: &mut Vec<String>) {
    match node.kind() {
        "call" => return,
        "identifier" => {
            let sym = node_text(node, src).trim();
            if !sym.is_empty() && !is_ignored_python_type(sym) {
                push_unique(uses, sym.to_string());
            }
            return;
        }
        "attribute" => {
            if let Some(sym) = extract_python_callable_name(node, src) {
                let tail = sym.rsplit('.').next().unwrap_or(&sym);
                if !is_ignored_python_type(&sym) && !is_ignored_python_type(tail) {
                    push_unique(uses, sym);
                }
            }
            return;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_type_uses(child, src, uses);
    }
}

fn collect_python_depends_and_calls(
    node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if node.kind() == "call"
        && let Some(fn_node) = node.child_by_field_name("function")
        && let Some(sym) = extract_python_callable_name(fn_node, src)
    {
        record_call_symbol(&sym, false, calls, uses);
        if (sym == "Depends" || sym.ends_with(".Depends"))
            && let Some(args_node) = node.child_by_field_name("arguments")
        {
            let mut arg_cur = args_node.walk();
            for arg in args_node.named_children(&mut arg_cur) {
                let target_node = if arg.kind() == "keyword_argument" {
                    arg.child_by_field_name("value")
                } else {
                    Some(arg)
                };
                if let Some(tn) = target_node
                    && let Some(dep_sym) = extract_python_callable_name(tn, src)
                {
                    record_call_symbol(&dep_sym, false, calls, uses);
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_depends_and_calls(child, src, calls, uses);
    }
}

fn collect_python_param_and_return_deps(
    fn_node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some(params_node) = fn_node.child_by_field_name("parameters") {
        collect_python_depends_and_calls(params_node, src, calls, uses);
        let mut cursor = params_node.walk();
        for child in params_node.named_children(&mut cursor) {
            if let Some(ty_node) = child.child_by_field_name("type") {
                collect_python_type_uses(ty_node, src, uses);
            } else if child.kind() == "type" {
                collect_python_type_uses(child, src, uses);
            }
        }
    }
    if let Some(ret_node) = fn_node.child_by_field_name("return_type") {
        collect_python_type_uses(ret_node, src, uses);
    }
}

fn extract_python_decorator_calls(
    dec_node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    let mut cursor = dec_node.walk();
    for child in dec_node.named_children(&mut cursor) {
        match child.kind() {
            "call" => {
                if let Some(fn_node) = child.child_by_field_name("function")
                    && let Some(sym) = extract_python_callable_name(fn_node, src)
                {
                    record_call_symbol(&sym, false, calls, uses);
                }
                if let Some(args_node) = child.child_by_field_name("arguments") {
                    collect_python_depends_and_calls(args_node, src, calls, uses);
                }
            }
            "identifier" | "attribute" => {
                if let Some(sym) = extract_python_callable_name(child, src) {
                    record_call_symbol(&sym, false, calls, uses);
                }
            }
            _ => {}
        }
    }
}

fn extract_python_class_fields(body_node: Node<'_>, src: &str) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut cls_uses = Vec::new();
    let mut cursor = body_node.walk();
    for stmt in body_node.named_children(&mut cursor) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        let mut inner_cur = stmt.walk();
        let Some(expr) = stmt.named_children(&mut inner_cur).next() else {
            continue;
        };
        if expr.kind() == "assignment"
            && let (Some(left), Some(ty)) = (
                expr.child_by_field_name("left"),
                expr.child_by_field_name("type"),
            )
            && left.kind() == "identifier"
        {
            let fname = node_text(left, src).trim();
            let ftype = collapse_whitespace(node_text(ty, src));
            if !fname.is_empty() && !ftype.is_empty() && fields.len() < 20 {
                fields.push(format!("{}: {}", fname, ftype));
            }
            collect_python_type_uses(ty, src, &mut cls_uses);
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, cls_uses)
}

fn collect_python_body_calls(
    node: Node<'_>,
    src: &str,
    skip_range: Option<(usize, usize)>,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some((ds, de)) = skip_range
        && node.start_byte() >= ds
        && node.end_byte() <= de
    {
        return;
    }
    if node.kind() == "call"
        && let Some(fn_node) = node.child_by_field_name("function")
        && let Some(sym) = extract_python_callable_name(fn_node, src)
    {
        record_call_symbol(&sym, false, calls, uses);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_body_calls(child, src, skip_range, calls, uses);
    }
}

fn handle_python_class(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    extra_uses: &[String],
    ctx: &mut WalkCtx<'_>,
) {
    let cls_name = node
        .child_by_field_name("name")
        .map(|n| node_text(n, ctx.content).to_string())
        .unwrap_or_default();
    if !cls_name.is_empty() {
        push_unique(&mut ctx.classes, cls_name.clone());
        for u in extra_uses {
            push_unique(ctx.class_uses.entry(cls_name.clone()).or_default(), u.clone());
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        if !cls_name.is_empty() {
            let (sig_opt, field_uses) = extract_python_class_fields(body, ctx.content);
            if let Some(sig) = sig_opt {
                ctx.class_signatures.insert(cls_name.clone(), sig);
            }
            for u in field_uses {
                push_unique(ctx.class_uses.entry(cls_name.clone()).or_default(), u);
            }
        }
        let next_cls = if cls_name.is_empty() {
            enclosing_class
        } else {
            Some(cls_name.as_str())
        };
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            walk_python_ast(child, next_cls, ctx);
        }
    }
}

fn handle_python_function(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    extra_calls: &[String],
    extra_uses: &[String],
    ctx: &mut WalkCtx<'_>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let raw_name = node_text(name_node, ctx.content);
    let body_node = node.child_by_field_name("body");
    let start_line = byte_to_line_1based(ctx.line_starts, node.start_byte());
    let end_line = trimmed_end_line_1based(
        ctx.content,
        ctx.line_starts,
        node.start_byte(),
        node.end_byte(),
    )
    .max(start_line);
    let qual_name = match enclosing_class {
        Some(cls) if !cls.is_empty() => format!("{}.{}", cls, raw_name),
        _ => raw_name.to_string(),
    };
    let signature = format_python_signature(
        ctx.content,
        node,
        raw_name,
        node.child_by_field_name("parameters"),
    );
    let (docstring, skip_doc) = body_node
        .map(|b| extract_python_docstring(ctx.content, b))
        .unwrap_or_default();
    let mut calls = Vec::new();
    let mut uses = Vec::new();
    for c in extra_calls {
        push_unique(&mut calls, c.clone());
    }
    for u in extra_uses {
        push_unique(&mut uses, u.clone());
    }
    collect_python_param_and_return_deps(node, ctx.content, &mut calls, &mut uses);
    if let Some(b) = body_node {
        collect_python_body_calls(b, ctx.content, skip_doc, &mut calls, &mut uses);
    }
    let slice_end = end_line.min(ctx.lines.len());
    let fn_source = if start_line >= 1 && start_line <= slice_end {
        ctx.lines[start_line - 1..slice_end].join("\n")
    } else {
        String::new()
    };
    ctx.functions.push(FunctionSpan {
        function_id: format!("FUNC:{}", qual_name),
        name: qual_name,
        start: start_line,
        end: end_line,
        signature,
        docstring,
        source: fn_source,
        language: "python".to_string(),
        calls,
        uses,
    });
    if let Some(b) = body_node {
        let mut cursor = b.walk();
        for child in b.named_children(&mut cursor) {
            walk_python_ast(child, None, ctx);
        }
    }
}

pub(super) fn walk_python_ast(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    ctx: &mut WalkCtx<'_>,
) {
    match node.kind() {
        "import_statement" | "import_from_statement" => {
            let imp = collapse_whitespace(node_text(node, ctx.content));
            if !imp.is_empty() {
                ctx.imports.push(imp);
            }
            return;
        }
        "decorated_definition" => {
            let mut dec_calls = Vec::new();
            let mut dec_uses = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "decorator" {
                    extract_python_decorator_calls(
                        child,
                        ctx.content,
                        &mut dec_calls,
                        &mut dec_uses,
                    );
                }
            }
            if let Some(def_node) = node.child_by_field_name("definition") {
                match def_node.kind() {
                    "function_definition" => {
                        handle_python_function(
                            def_node,
                            enclosing_class,
                            &dec_calls,
                            &dec_uses,
                            ctx,
                        );
                    }
                    "class_definition" => {
                        handle_python_class(def_node, enclosing_class, &dec_uses, ctx);
                    }
                    _ => walk_python_ast(def_node, enclosing_class, ctx),
                }
            }
            return;
        }
        "class_definition" => {
            handle_python_class(node, enclosing_class, &[], ctx);
            return;
        }
        "function_definition" => {
            handle_python_function(node, enclosing_class, &[], &[], ctx);
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_python_ast(child, enclosing_class, ctx);
    }
}
