use crate::foundation::types::FunctionSpan;
use std::collections::HashMap;
use tree_sitter::Node;

pub(super) struct WalkCtx<'a> {
    pub content: &'a str,
    pub lines: &'a [&'a str],
    pub line_starts: &'a [usize],
    pub grammar_tag: &'a str,
    pub file_lang: &'a str,
    pub imports: Vec<String>,
    pub classes: Vec<String>,
    pub class_signatures: HashMap<String, String>,
    pub class_uses: HashMap<String, Vec<String>>,
    pub functions: Vec<FunctionSpan>,
}

pub(super) fn compute_line_starts(content: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' && idx < content.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

pub(super) fn byte_to_line_1based(line_starts: &[usize], byte_idx: usize) -> usize {
    match line_starts.binary_search(&byte_idx) {
        Ok(idx) => idx + 1,
        Err(ins) => ins.max(1),
    }
}

pub(super) fn trimmed_end_line_1based(
    content: &str,
    line_starts: &[usize],
    start_byte: usize,
    raw_end_byte: usize,
) -> usize {
    let bytes = content.as_bytes();
    let mut end = raw_end_byte.min(bytes.len());
    while end > start_byte {
        let prev = bytes[end - 1];
        if matches!(prev, b' ' | b'\t' | b'\r' | b'\n') {
            end -= 1;
        } else {
            break;
        }
    }
    let anchor = end.saturating_sub(1).max(start_byte);
    byte_to_line_1based(line_starts, anchor)
}

pub(super) fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

pub(super) fn is_ignored_call_name(sym: &str, is_brace: bool) -> bool {
    if is_brace {
        matches!(
            sym,
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "match"
                | "return"
                | "Some"
                | "Ok"
                | "Err"
        )
    } else {
        matches!(
            sym,
            "if" | "for"
                | "while"
                | "return"
                | "print"
                | "len"
                | "range"
                | "isinstance"
                | "super"
        )
    }
}

pub(super) fn record_call_symbol(
    sym: &str,
    is_brace: bool,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    let trimmed = sym.trim();
    if trimmed.is_empty() || is_ignored_call_name(trimmed, is_brace) {
        return;
    }
    if trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
    {
        push_unique(uses, trimmed.to_string());
    }
    push_unique(calls, trimmed.to_string());
}

pub(super) fn unwrap_paren_expr(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(inner) = node.named_children(&mut cursor).next() else {
            break;
        };
        node = inner;
    }
    node
}
