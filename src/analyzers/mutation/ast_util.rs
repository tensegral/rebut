//! Shared Tier-M0 pure AST & comment/string masking helpers for `analyzers::mutation`.

use crate::analyzers::ts_parser::{select_ts_language, with_ts_parser};
use tree_sitter::{Node, Tree};

/// Parses a Core-4 source file via Tree-sitter, returning `(Tree, grammar_tag)`.
pub(crate) fn parse_core4_tree(
    src_content: &str,
    rel_path: &str,
    lang: &str,
) -> Option<(Tree, &'static str)> {
    let (ts_lang, grammar_tag) = select_ts_language(rel_path, lang)?;
    let tree = with_ts_parser(&ts_lang, |parser| parser.parse(src_content, None))??;
    Some((tree, grammar_tag))
}

fn node_has_probeable_body(node: Node<'_>) -> bool {
    node.child_by_field_name("body").is_some()
}

/// Finds the best-matching Tree-sitter function/method AST node covering `(target_start_1based..=target_end_1based)`.
pub(crate) fn find_fn_ast_node<'a>(
    node: Node<'a>,
    target_start_1based: usize,
    target_end_1based: usize,
    best: &mut Option<(u8, usize, Node<'a>)>,
) {
    let kind = node.kind();
    let is_fn_kind = matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
    );
    if is_fn_kind && node_has_probeable_body(node) {
        let s = node.start_position().row + 1;
        let e = node.end_position().row + 1;
        let span_len = e.saturating_sub(s);
        let rank = if s == target_start_1based && e == target_end_1based {
            Some(0u8)
        } else if s == target_start_1based {
            Some(1u8)
        } else if s <= target_start_1based && e >= target_start_1based {
            Some(2u8)
        } else {
            None
        };
        if let Some(r) = rank {
            let replace = match best {
                None => true,
                Some((br, b_len, _)) => r < *br || (r == *br && span_len < *b_len),
            };
            if replace {
                *best = Some((r, span_len, node));
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_fn_ast_node(child, target_start_1based, target_end_1based, best);
    }
}

pub(crate) fn is_rust_const_fn(fn_node: Node<'_>, src_content: &str) -> bool {
    if fn_node.kind() != "function_item" {
        return false;
    }
    let mut cursor = fn_node.walk();
    for child in fn_node.children(&mut cursor) {
        if child.kind() == "function_modifiers" {
            let mods = src_content
                .get(child.start_byte()..child.end_byte())
                .unwrap_or("");
            if mods.split_whitespace().any(|tok| tok == "const") {
                return true;
            }
        }
    }
    if let Some(body) = fn_node.child_by_field_name("body") {
        let header = src_content
            .get(fn_node.start_byte()..body.start_byte())
            .unwrap_or("");
        if let Some(fn_pos) = header.find("fn ") {
            let before_fn = &header[..fn_pos];
            if before_fn.split_whitespace().any(|tok| tok == "const") {
                return true;
            }
        }
    }
    false
}

pub(crate) fn is_rust_no_std(src_content: &str) -> bool {
    src_content.contains("#![no_std]")
        || (src_content.contains("#![cfg_attr(") && src_content.contains("no_std"))
}

/// Replaces C-style/Java/C#/C++ comments (`//`, `/*...*/`) and string/char literals
/// (`"..."`, Java `"""..."""`, C# `@"..."`, `'...'`) with ASCII spaces while preserving
/// exact byte offsets and line breaks (`\n`, `\r`).
///
/// Used ONLY for non-Core-4 Open JSON Runner Protocol files where no built-in Tree-sitter
/// grammar is bundled.
pub(crate) fn mask_c_style_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;

    let blank_byte = |b: u8| if b == b'\n' || b == b'\r' { b } else { b' ' };

    while i < len {
        // 1. Line comment `// ...`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                out[i] = blank_byte(bytes[i]);
                i += 1;
            }
            continue;
        }
        // 2. Block comment `/* ... */`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    break;
                }
                out[i] = blank_byte(bytes[i]);
                i += 1;
            }
            continue;
        }
        // 3. Java text block `""" ... """`
        if bytes[i] == b'"'
            && i + 2 < len
            && bytes[i + 1] == b'"'
            && bytes[i + 2] == b'"'
        {
            out[i] = b' ';
            out[i + 1] = b' ';
            out[i + 2] = b' ';
            i += 3;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    out[i] = b' ';
                    out[i + 1] = blank_byte(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"'
                    && i + 2 < len
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    out[i + 2] = b' ';
                    i += 3;
                    break;
                }
                out[i] = blank_byte(bytes[i]);
                i += 1;
            }
            continue;
        }
        // 4. C# verbatim string `@" ... "` (with `""` escape)
        if bytes[i] == b'@' && i + 1 < len && bytes[i + 1] == b'"' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < len {
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        out[i] = b' ';
                        out[i + 1] = b' ';
                        i += 2;
                        continue;
                    }
                    out[i] = b' ';
                    i += 1;
                    break;
                }
                out[i] = blank_byte(bytes[i]);
                i += 1;
            }
            continue;
        }
        // 5. Regular double-quoted string `" ... "`
        if bytes[i] == b'"' {
            out[i] = b' ';
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    out[i] = b' ';
                    out[i + 1] = blank_byte(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                let ch = bytes[i];
                out[i] = b' ';
                i += 1;
                if ch == b'"' {
                    break;
                }
            }
            continue;
        }
        // 6. Single-quoted char literal `' ... '`
        if bytes[i] == b'\'' {
            out[i] = b' ';
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    out[i] = b' ';
                    out[i + 1] = blank_byte(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                let ch = bytes[i];
                out[i] = b' ';
                i += 1;
                if ch == b'\'' {
                    break;
                }
            }
            continue;
        }
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}
