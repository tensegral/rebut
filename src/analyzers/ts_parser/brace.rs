use super::common::{
    WalkCtx, byte_to_line_1based, collapse_whitespace, push_unique, record_call_symbol,
    trimmed_end_line_1based, unwrap_paren_expr,
};
use super::routes::{
    collect_rust_inline_route_handlers, collect_rust_route_arg_refs, extract_brace_call_symbol,
    extract_brace_docstring, extract_handler_ref_symbol, extract_route_call_info,
};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use tree_sitter::Node;

fn clean_brace_signature_header(raw_header: &str) -> String {
    let mut in_block_comment = false;
    let parts: Vec<String> = raw_header
        .lines()
        .map(|l| strip_header_comments(l, &mut in_block_comment))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    collapse_whitespace(&parts.join(" "))
}

fn strip_header_comments(line: &str, in_block_comment: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();
    let mut in_quote: Option<char> = None;

    while let Some((_, ch)) = chars.next() {
        if *in_block_comment {
            if ch == '*' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '/') {
                let _ = chars.next();
                *in_block_comment = false;
            }
            continue;
        }
        if let Some(q) = in_quote {
            out.push(ch);
            if ch == '\\' {
                if let Some((_, esc)) = chars.next() {
                    out.push(esc);
                }
                continue;
            }
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '/' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '/') {
            break;
        }
        if ch == '/' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '*') {
            let _ = chars.next();
            *in_block_comment = true;
            continue;
        }
        if matches!(ch, '"' | '`' | '\'') {
            if ch == '\'' {
                let is_short_char = {
                    let mut look = chars.clone();
                    match look.next() {
                        Some((_, '\\')) => {
                            let _ = look.next();
                            matches!(look.next(), Some((_, '\'')))
                        }
                        Some((_, next_c)) if next_c != '\'' => {
                            matches!(look.next(), Some((_, '\'')))
                        }
                        _ => false,
                    }
                };
                if !is_short_char {
                    out.push(ch);
                    continue;
                }
            }
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        out.push(ch);
    }
    out
}

fn collect_brace_body_calls(
    node: Node<'_>,
    src: &str,
    grammar_tag: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some(sym) = extract_brace_call_symbol(node, src, grammar_tag) {
        record_call_symbol(&sym, true, calls, uses);
    }
    if let Some((_method, _path, route_args)) = extract_route_call_info(node, src, grammar_tag) {
        for arg in route_args {
            if grammar_tag == "rust" {
                collect_rust_route_arg_refs(arg, src, grammar_tag, calls, uses);
            } else if let Some(sym) = extract_handler_ref_symbol(arg, src, grammar_tag) {
                record_call_symbol(&sym, true, calls, uses);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_brace_body_calls(child, src, grammar_tag, calls, uses);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_brace_function(
    ctx: &mut WalkCtx<'_>,
    raw_name: &str,
    qual_name: &str,
    allow_constructor: bool,
    span_start_byte: usize,
    span_end_byte: usize,
    body_node: Node<'_>,
    extra_calls: &[String],
) {
    if raw_name.is_empty()
        || qual_name.is_empty()
        || matches!(
            raw_name,
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "match"
                | "return"
                | "function"
                | "fn"
                | "func"
                | "delete"
                | "new"
                | "throw"
        )
        || (raw_name == "constructor" && !allow_constructor)
    {
        return;
    }

    let start_line = byte_to_line_1based(ctx.line_starts, span_start_byte);
    let end_line =
        trimmed_end_line_1based(ctx.content, ctx.line_starts, span_start_byte, span_end_byte)
            .max(start_line);

    let sig_end = body_node
        .start_byte()
        .max(span_start_byte)
        .min(ctx.content.len());
    let raw_header = &ctx.content[span_start_byte.min(ctx.content.len())..sig_end];
    let signature = clean_brace_signature_header(raw_header);
    let docstring = extract_brace_docstring(ctx.lines, start_line.saturating_sub(1));

    let mut calls = Vec::new();
    let mut uses = Vec::new();
    for c in extra_calls {
        record_call_symbol(c, true, &mut calls, &mut uses);
    }
    collect_brace_body_calls(body_node, ctx.content, ctx.grammar_tag, &mut calls, &mut uses);

    let slice_end = end_line.min(ctx.lines.len());
    let fn_source = if start_line >= 1 && start_line <= slice_end {
        ctx.lines[start_line - 1..slice_end].join("\n")
    } else {
        String::new()
    };

    ctx.functions.push(FunctionSpan {
        function_id: format!("FUNC:{}", qual_name),
        name: qual_name.to_string(),
        start: start_line,
        end: end_line,
        signature,
        docstring,
        source: fn_source,
        language: ctx.file_lang.to_string(),
        calls,
        uses,
    });
}

fn find_export_ancestor_start(node: Node<'_>) -> usize {
    let mut start = node.start_byte();
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "export_statement" {
            start = p.start_byte();
            break;
        }
        if !matches!(
            p.kind(),
            "variable_declarator"
                | "lexical_declaration"
                | "variable_declaration"
                | "parenthesized_expression"
        ) {
            break;
        }
        if matches!(p.kind(), "lexical_declaration" | "variable_declaration") {
            let mut c = p.walk();
            let decl_count = p
                .named_children(&mut c)
                .filter(|ch| ch.kind() == "variable_declarator")
                .count();
            if decl_count <= 1 {
                start = p.start_byte();
                cur = p.parent();
                continue;
            }
            break;
        }
        cur = p.parent();
    }
    start
}

fn extract_rust_impl_type_name(node: Node<'_>, src: &str) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "type_identifier" => return Some(node_text(cur, src).trim().to_string()),
            "generic_type" | "reference_type" | "pointer_type" => {
                cur = cur.child_by_field_name("type")?;
            }
            "scoped_type_identifier" => {
                cur = cur.child_by_field_name("name")?;
            }
            _ => {
                let raw = node_text(cur, src).split('<').next().unwrap_or("").trim();
                let tail = raw.rsplit("::").next().unwrap_or(raw).trim();
                return if tail.is_empty() {
                    None
                } else {
                    Some(tail.to_string())
                };
            }
        }
    }
    None
}

fn extract_go_receiver_type_name(recv_node: Node<'_>, src: &str) -> Option<String> {
    let mut cursor = recv_node.walk();
    for param in recv_node.named_children(&mut cursor) {
        if param.kind() == "parameter_declaration"
            && let Some(ty) = param.child_by_field_name("type")
        {
            let mut cur = ty;
            for _ in 0..6 {
                match cur.kind() {
                    "type_identifier" => return Some(node_text(cur, src).trim().to_string()),
                    "pointer_type" => {
                        let mut pc = cur.walk();
                        if let Some(inner) = cur.named_children(&mut pc).next() {
                            cur = inner;
                            continue;
                        }
                        break;
                    }
                    "generic_type" => {
                        if let Some(inner) = cur.child_by_field_name("type") {
                            cur = inner;
                            continue;
                        }
                        break;
                    }
                    "qualified_type" => {
                        if let Some(name) = cur.child_by_field_name("name") {
                            cur = name;
                            continue;
                        }
                        break;
                    }
                    _ => break,
                }
            }
            let cleaned = node_text(cur, src)
                .trim()
                .trim_start_matches('*')
                .split('[')
                .next()
                .unwrap_or("")
                .trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn is_ignored_brace_type(sym: &str) -> bool {
    matches!(
        sym,
        "string"
            | "number"
            | "boolean"
            | "void"
            | "any"
            | "unknown"
            | "never"
            | "null"
            | "undefined"
            | "object"
            | "Array"
            | "Record"
            | "Partial"
            | "Required"
            | "Readonly"
            | "Pick"
            | "Omit"
            | "Promise"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "float32"
            | "float64"
            | "bool"
            | "byte"
            | "rune"
            | "error"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "String"
            | "str"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Arc"
            | "Rc"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
    )
}

fn collect_brace_type_uses(node: Node<'_>, src: &str, uses: &mut Vec<String>) {
    if matches!(node.kind(), "type_identifier" | "identifier") {
        let sym = node_text(node, src).trim();
        if !sym.is_empty() && !is_ignored_brace_type(sym) {
            push_unique(uses, sym.to_string());
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_brace_type_uses(child, src, uses);
    }
}

fn extract_ts_object_fields(body_node: Node<'_>, src: &str) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    let mut cursor = body_node.walk();
    for ch in body_node.named_children(&mut cursor) {
        if ch.kind() == "property_signature"
            && let Some(name_node) = ch.child_by_field_name("name")
        {
            let fname = node_text(name_node, src).trim();
            let ftype = ch
                .child_by_field_name("type")
                .map(|ty| {
                    collect_brace_type_uses(ty, src, &mut uses);
                    collapse_whitespace(node_text(ty, src))
                        .trim_start_matches(':')
                        .trim()
                        .to_string()
                })
                .unwrap_or_else(|| "any".to_string());
            if !fname.is_empty() && fields.len() < 20 {
                fields.push(format!("{}: {}", fname, ftype));
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn extract_go_struct_fields(struct_node: Node<'_>, src: &str) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    let mut sc = struct_node.walk();
    for ch in struct_node.named_children(&mut sc) {
        if ch.kind() == "field_declaration_list" {
            let mut fc = ch.walk();
            for field in ch.named_children(&mut fc) {
                if field.kind() == "field_declaration" {
                    let fname = field
                        .child_by_field_name("name")
                        .map(|n| collapse_whitespace(node_text(n, src)))
                        .unwrap_or_default();
                    if let Some(ty) = field.child_by_field_name("type") {
                        collect_brace_type_uses(ty, src, &mut uses);
                        let ftype = collapse_whitespace(node_text(ty, src));
                        if !fname.is_empty() && fields.len() < 20 {
                            fields.push(format!("{}: {}", fname, ftype));
                        } else if !ftype.is_empty() && fields.len() < 20 {
                            fields.push(ftype);
                        }
                    }
                }
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn extract_rust_struct_fields(struct_node: Node<'_>, src: &str) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    if let Some(body) = struct_node.child_by_field_name("body")
        && body.kind() == "field_declaration_list"
    {
        let mut fc = body.walk();
        for field in body.named_children(&mut fc) {
            if field.kind() == "field_declaration"
                && let (Some(name_node), Some(ty_node)) = (
                    field.child_by_field_name("name"),
                    field.child_by_field_name("type"),
                )
            {
                let fname = node_text(name_node, src).trim();
                let ftype = collapse_whitespace(node_text(ty_node, src));
                collect_brace_type_uses(ty_node, src, &mut uses);
                if !fname.is_empty() && !ftype.is_empty() && fields.len() < 20 {
                    fields.push(format!("{}: {}", fname, ftype));
                }
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn handle_route_call_node(call_node: Node<'_>, in_function: bool, ctx: &mut WalkCtx<'_>) -> bool {
    let Some((raw_method, path, route_args)) =
        extract_route_call_info(call_node, ctx.content, ctx.grammar_tag)
    else {
        return false;
    };

    if let Some(fn_node) = call_node.child_by_field_name("function") {
        let mut fc = fn_node.walk();
        for ch in fn_node.named_children(&mut fc) {
            if ch.kind() == "call_expression" {
                walk_brace_ast(ch, None, in_function, ctx);
            }
        }
    }

    let mut emitted_inline = false;
    let mut handler_refs: Vec<String> = Vec::new();
    let default_method = if raw_method == "ROUTE" {
        "ANY"
    } else {
        raw_method
    };

    for arg in route_args {
        let unwrapped = unwrap_paren_expr(arg);
        if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") {
            if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                && let Some(body_node) = unwrapped.child_by_field_name("body")
            {
                let route_name = format!("route:{}:{}", default_method, path);
                push_brace_function(
                    ctx,
                    &route_name,
                    &route_name,
                    false,
                    unwrapped.start_byte(),
                    unwrapped.end_byte(),
                    body_node,
                    &[],
                );
                emitted_inline = true;
                walk_children(body_node, None, true, ctx);
                continue;
            }
        } else if ctx.grammar_tag == "go" {
            if unwrapped.kind() == "func_literal"
                && let Some(body_node) = unwrapped.child_by_field_name("body")
            {
                let route_name = format!("route:{}:{}", default_method, path);
                push_brace_function(
                    ctx,
                    &route_name,
                    &route_name,
                    false,
                    unwrapped.start_byte(),
                    unwrapped.end_byte(),
                    body_node,
                    &[],
                );
                emitted_inline = true;
                walk_children(body_node, None, true, ctx);
                continue;
            }
        } else if ctx.grammar_tag == "rust" {
            let mut inline_handlers = Vec::new();
            collect_rust_inline_route_handlers(
                arg,
                default_method,
                ctx.content,
                &mut inline_handlers,
            );
            if !inline_handlers.is_empty() {
                for (m, handler_node, body_node) in inline_handlers {
                    let route_name = format!("route:{}:{}", m, path);
                    push_brace_function(
                        ctx,
                        &route_name,
                        &route_name,
                        false,
                        handler_node.start_byte(),
                        handler_node.end_byte(),
                        body_node,
                        &[],
                    );
                    emitted_inline = true;
                    walk_children(body_node, None, true, ctx);
                }
                continue;
            }
            collect_rust_route_arg_refs(
                arg,
                ctx.content,
                ctx.grammar_tag,
                &mut handler_refs,
                &mut Vec::new(),
            );
            continue;
        }

        if let Some(sym) = extract_handler_ref_symbol(arg, ctx.content, ctx.grammar_tag) {
            push_unique(&mut handler_refs, sym);
        }
    }

    if !in_function && !emitted_inline && !handler_refs.is_empty() {
        let route_name = format!("route:{}:{}", default_method, path);
        push_brace_function(
            ctx,
            &route_name,
            &route_name,
            false,
            call_node.start_byte(),
            call_node.end_byte(),
            call_node,
            &handler_refs,
        );
    }

    true
}

fn qualify_brace_name(enclosing_class: Option<&str>, raw_name: &str) -> String {
    match enclosing_class {
        Some(cls) if !cls.is_empty() => format!("{}.{}", cls, raw_name),
        _ => raw_name.to_string(),
    }
}

fn is_rust_cfg_test_attr_str(attr_txt: &str) -> bool {
    let compact: String = attr_txt.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .unwrap_or(&compact);
    norm == "cfg(test)]"
        || norm.starts_with("cfg(all(test,")
        || (norm.starts_with("cfg(all(") && (norm.contains(",test)") || norm.contains(",test,")))
}

fn has_rust_cfg_test_attribute(node: Node<'_>, content: &str) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        let k = sib.kind();
        if k == "attribute_item" {
            if is_rust_cfg_test_attr_str(node_text(sib, content)) {
                return true;
            }
        } else if !matches!(k, "line_comment" | "block_comment") {
            break;
        }
        prev = sib.prev_sibling();
    }
    if matches!(node.kind(), "source_file" | "mod_item") {
        let check_node = if node.kind() == "mod_item" {
            node.child_by_field_name("body").unwrap_or(node)
        } else {
            node
        };
        let mut c = check_node.walk();
        for ch in check_node.named_children(&mut c) {
            if ch.kind() == "inner_attribute_item"
                && is_rust_cfg_test_attr_str(node_text(ch, content))
            {
                return true;
            }
        }
    }
    false
}

fn walk_children(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    in_function: bool,
    ctx: &mut WalkCtx<'_>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_brace_ast(child, enclosing_class, in_function, ctx);
    }
}

fn try_walk_brace_type_decl(node: Node<'_>, ctx: &mut WalkCtx<'_>) -> bool {
    let kind = node.kind();
    if matches!(
        kind,
        "class_declaration" | "abstract_class_declaration" | "struct_item"
    ) && let Some(name_node) = node.child_by_field_name("name")
    {
        let cls_name = node_text(name_node, ctx.content).trim().to_string();
        if !cls_name.is_empty() {
            push_unique(&mut ctx.classes, cls_name.clone());
            if kind == "struct_item" && ctx.grammar_tag == "rust" {
                let (sig_opt, cls_uses) = extract_rust_struct_fields(node, ctx.content);
                if let Some(sig) = sig_opt {
                    ctx.class_signatures.insert(cls_name.clone(), sig);
                }
                if !cls_uses.is_empty() {
                    ctx.class_uses
                        .entry(cls_name.clone())
                        .or_default()
                        .extend(cls_uses);
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_children(body, Some(cls_name.as_str()), false, ctx);
                return true;
            }
        }
        return false;
    }

    if matches!(ctx.grammar_tag, "typescript" | "tsx")
        && kind == "interface_declaration"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let iface_name = node_text(name_node, ctx.content).trim().to_string();
        if !iface_name.is_empty() {
            push_unique(&mut ctx.classes, iface_name.clone());
            if let Some(body) = node.child_by_field_name("body") {
                let (sig_opt, cls_uses) = extract_ts_object_fields(body, ctx.content);
                if let Some(sig) = sig_opt {
                    ctx.class_signatures.insert(iface_name.clone(), sig);
                }
                if !cls_uses.is_empty() {
                    ctx.class_uses
                        .entry(iface_name)
                        .or_default()
                        .extend(cls_uses);
                }
            }
        }
        return true;
    }

    if matches!(ctx.grammar_tag, "typescript" | "tsx")
        && kind == "type_alias_declaration"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let alias_name = node_text(name_node, ctx.content).trim().to_string();
        if !alias_name.is_empty() {
            push_unique(&mut ctx.classes, alias_name.clone());
            if let Some(val_node) = node.child_by_field_name("value") {
                if val_node.kind() == "object_type" {
                    let (sig_opt, cls_uses) = extract_ts_object_fields(val_node, ctx.content);
                    if let Some(sig) = sig_opt {
                        ctx.class_signatures.insert(alias_name.clone(), sig);
                    }
                    if !cls_uses.is_empty() {
                        ctx.class_uses
                            .entry(alias_name)
                            .or_default()
                            .extend(cls_uses);
                    }
                } else {
                    let mut cls_uses = Vec::new();
                    collect_brace_type_uses(val_node, ctx.content, &mut cls_uses);
                    let raw_ty = collapse_whitespace(node_text(val_node, ctx.content));
                    if !raw_ty.is_empty() {
                        ctx.class_signatures
                            .insert(alias_name.clone(), format!("type: {}", raw_ty));
                    }
                    if !cls_uses.is_empty() {
                        ctx.class_uses
                            .entry(alias_name)
                            .or_default()
                            .extend(cls_uses);
                    }
                }
            }
        }
        return true;
    }

    if ctx.grammar_tag == "go"
        && kind == "type_spec"
        && let Some(ty_node) = node.child_by_field_name("type")
        && ty_node.kind() == "struct_type"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let struct_name = node_text(name_node, ctx.content).trim().to_string();
        if !struct_name.is_empty() {
            push_unique(&mut ctx.classes, struct_name.clone());
            let (sig_opt, cls_uses) = extract_go_struct_fields(ty_node, ctx.content);
            if let Some(sig) = sig_opt {
                ctx.class_signatures.insert(struct_name.clone(), sig);
            }
            if !cls_uses.is_empty() {
                ctx.class_uses
                    .entry(struct_name)
                    .or_default()
                    .extend(cls_uses);
            }
        }
        return true;
    }

    if ctx.grammar_tag == "rust" && kind == "impl_item" {
        let impl_cls = node
            .child_by_field_name("type")
            .and_then(|t| extract_rust_impl_type_name(t, ctx.content));
        if let Some(body) = node.child_by_field_name("body") {
            walk_children(body, impl_cls.as_deref(), false, ctx);
            return true;
        }
    }

    false
}

fn try_walk_brace_fn_decl(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    in_function: bool,
    ctx: &mut WalkCtx<'_>,
) -> bool {
    match node.kind() {
        "call_expression" => handle_route_call_node(node, in_function, ctx),
        "function_item" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let raw_name = node_text(name_node, ctx.content).trim();
                let qual_name = qualify_brace_name(enclosing_class, raw_name);
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    false,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                    &[],
                );
                walk_children(body_node, None, true, ctx);
                return true;
            }
            false
        }
        "function_declaration" | "generator_function_declaration" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let start_byte = if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") {
                    find_export_ancestor_start(node)
                } else {
                    node.start_byte()
                };
                let raw_name = node_text(name_node, ctx.content).trim();
                let qual_name = qualify_brace_name(enclosing_class, raw_name);
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    false,
                    start_byte,
                    node.end_byte(),
                    body_node,
                    &[],
                );
                walk_children(body_node, None, true, ctx);
                return true;
            }
            false
        }
        "method_declaration" | "method_definition" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let raw_name = node_text(name_node, ctx.content).trim();
                let go_recv_cls = if ctx.grammar_tag == "go" && node.kind() == "method_declaration"
                {
                    node.child_by_field_name("receiver")
                        .and_then(|r| extract_go_receiver_type_name(r, ctx.content))
                } else {
                    None
                };
                let eff_cls = go_recv_cls.as_deref().or(enclosing_class);
                let qual_name = qualify_brace_name(eff_cls, raw_name);
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    eff_cls.is_some(),
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                    &[],
                );
                walk_children(body_node, None, true, ctx);
                return true;
            }
            false
        }
        "public_field_definition" | "field_definition"
            if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript")
                && enclosing_class.is_some() =>
        {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                let unwrapped = unwrap_paren_expr(val_node);
                if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                    && let Some(body_node) = unwrapped.child_by_field_name("body")
                {
                    let raw_name = node_text(name_node, ctx.content).trim();
                    let qual_name = qualify_brace_name(enclosing_class, raw_name);
                    push_brace_function(
                        ctx,
                        raw_name,
                        &qual_name,
                        false,
                        node.start_byte(),
                        node.end_byte(),
                        body_node,
                        &[],
                    );
                    walk_children(body_node, None, true, ctx);
                    return true;
                }
            }
            false
        }
        "variable_declarator" if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") => {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) && name_node.kind() == "identifier"
            {
                let unwrapped = unwrap_paren_expr(val_node);
                if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                    && let Some(body_node) = unwrapped.child_by_field_name("body")
                {
                    let start_byte = find_export_ancestor_start(node);
                    let end_byte = node
                        .parent()
                        .filter(|p| {
                            matches!(p.kind(), "lexical_declaration" | "variable_declaration")
                                && p.named_child_count() <= 1
                        })
                        .map_or_else(|| node.end_byte(), |p| p.end_byte());
                    let raw_name = node_text(name_node, ctx.content).trim();
                    let qual_name = qualify_brace_name(enclosing_class, raw_name);
                    push_brace_function(
                        ctx,
                        raw_name,
                        &qual_name,
                        false,
                        start_byte,
                        end_byte,
                        body_node,
                        &[],
                    );
                    walk_children(body_node, None, true, ctx);
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

pub(super) fn walk_brace_ast(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    in_function: bool,
    ctx: &mut WalkCtx<'_>,
) {
    let kind = node.kind();

    if ctx.grammar_tag == "rust" && has_rust_cfg_test_attribute(node, ctx.content) {
        return;
    }
    if matches!(kind, "use_declaration" | "import_statement") {
        let imp = collapse_whitespace(node_text(node, ctx.content));
        if !imp.is_empty() {
            ctx.imports.push(imp);
        }
        return;
    }
    if ctx.grammar_tag == "go" && kind == "import_spec" {
        let path_txt = node_text(node, ctx.content).trim().to_string();
        if !path_txt.is_empty() {
            ctx.imports.push(format!("import {}", path_txt));
        }
        return;
    }
    if try_walk_brace_type_decl(node, ctx) {
        return;
    }
    if try_walk_brace_fn_decl(node, enclosing_class, in_function, ctx) {
        return;
    }
    walk_children(node, enclosing_class, in_function, ctx);
}
