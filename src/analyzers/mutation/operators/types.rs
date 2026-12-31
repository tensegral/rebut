//! Shared internal types and safe byte-range replacement helpers for `operators/*`.

use crate::analyzers::ast_index::is_brace_language_source;
use crate::analyzers::ts_parser::select_ts_language;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub(super) struct AstCandidate {
    /// Google TSE'21 productivity order:
    /// 1 = ROR, 2 = LCR, 3 = SBR/SDL, 4 = Return/Chain, 5 = AOR, 6 = UOI
    pub group_priority: u8,
    pub line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
    pub desc: String,
    pub persona: &'static str,
}

#[derive(Default)]
pub(super) struct GoScopeStats {
    pub file_pkg_refs: HashMap<String, usize>,
    pub fn_local_decls: HashSet<String>,
    pub fn_ident_refs: HashMap<String, usize>,
}

pub(super) fn infer_language_tag(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
) -> &'static str {
    if let Some((_, tag)) = select_ts_language(rel_path.unwrap_or(""), lang.unwrap_or("")) {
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
    if is_brace_language_source(s) {
        "typescript"
    } else {
        "python"
    }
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
pub(super) fn apply_guarded_replacement(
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

pub(super) fn line_slice_for_byte(src: &str, byte_idx: usize) -> &str {
    let clamped = byte_idx.min(src.len());
    let start = src[..clamped].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = src[clamped..]
        .find('\n')
        .map(|i| clamped + i)
        .unwrap_or(src.len());
    src.get(start..end).unwrap_or("").trim_end_matches('\r')
}
