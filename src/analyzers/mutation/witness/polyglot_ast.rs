//! Core-4 Polyglot shared types, clamped boundary seed harvester, and JS/TS Tree-sitter 0.23
//! purity gate + AST export normalizer (`<= 4/6` internal fan-out).

use super::common::{
    MAX_HARVESTED_MAGNITUDE, MAX_WITNESS_PARAMS, WitnessVal, is_valid_ascii_ident,
};
use crate::analyzers::mutation::ast_util::{find_fn_ast_node, parse_core4_tree};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use serde::Serialize;
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IntBounds {
    pub min: i128,
    pub max: i128,
}

impl IntBounds {
    pub(super) const I64: Self = Self {
        min: i64::MIN as i128,
        max: i64::MAX as i128,
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ParamTypeKind {
    Bool,
    Int(IntBounds, String),
    JsNumber,
    Float(String),
    Str { owned: bool },
    SliceInt { elem_ty: String, owned: bool },
    SliceStr { owned: bool },
    SliceBool { owned: bool },
    SliceFloat { elem_ty: String, owned: bool },
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReturnTypeKind {
    AnyJs,
    GoSingle { is_float: bool, is_slice_float: bool },
    GoErrorTuple { is_float: bool, is_slice_float: bool },
    RustPrim { is_float: bool },
    RustStr,
    RustOption { is_float: bool },
    RustResult { is_float: bool },
}

#[derive(Debug, Clone)]
pub(super) struct PolyglotParam {
    pub name: String,
    pub kind: ParamTypeKind,
}

#[derive(Debug, Default, Clone, Serialize)]
pub(super) struct PolyglotSeeds {
    pub ints: Vec<i64>,
    pub floats: Vec<f64>,
    pub strs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct GoImportSpec {
    pub alias: Option<String>,
    pub path: String,
}

#[derive(Debug, Clone)]
pub(super) struct PolyglotFnSpec {
    pub short_name: String,
    pub params: Vec<PolyglotParam>,
    pub return_kind: ReturnTypeKind,
    pub seeds: PolyglotSeeds,
    /// Go package name (for Go targets).
    pub go_package: Option<String>,
    /// Allowlisted pure Go imports referenced inside `matched_fn`.
    pub go_imports: Vec<GoImportSpec>,
    /// Byte offset inside `original_code` where Rust `#[cfg(test)]` sibling items & harness insert.
    pub rust_insert_offset: usize,
}

pub(super) fn build_param_pools(
    params: &[PolyglotParam],
    seeds: &PolyglotSeeds,
) -> Vec<Vec<WitnessVal>> {
    params
        .iter()
        .map(|p| match &p.kind {
            ParamTypeKind::Bool => vec![WitnessVal::Bool(false), WitnessVal::Bool(true)],
            ParamTypeKind::Int(bounds, _) => {
                let mut vals: Vec<i64> = seeds
                    .ints
                    .iter()
                    .copied()
                    .filter(|&v| {
                        let w = v as i128;
                        w >= bounds.min && w <= bounds.max
                    })
                    .take(8)
                    .collect();
                for fallback in [0i64, 1, 2, -1] {
                    let w = fallback as i128;
                    if w >= bounds.min && w <= bounds.max && !vals.contains(&fallback) {
                        vals.push(fallback);
                    }
                }
                vals.into_iter().take(8).map(WitnessVal::Int).collect()
            }
            ParamTypeKind::JsNumber => {
                let mut out: Vec<WitnessVal> = seeds
                    .ints
                    .iter()
                    .take(6)
                    .copied()
                    .map(WitnessVal::Int)
                    .collect();
                for &f in seeds.floats.iter().take(6) {
                    let is_int_already = f.fract().abs() < 1e-12
                        && out.iter().any(|w| matches!(w, WitnessVal::Int(i) if (*i as f64 - f).abs() < 1e-12));
                    if !is_int_already {
                        out.push(WitnessVal::Float(f));
                    }
                    if out.len() >= 10 {
                        break;
                    }
                }
                if out.is_empty() {
                    out.extend([0, 1, -1, 2].into_iter().map(WitnessVal::Int));
                }
                out
            }
            ParamTypeKind::Float(_) => {
                let mut out: Vec<WitnessVal> = seeds
                    .floats
                    .iter()
                    .take(6)
                    .copied()
                    .map(WitnessVal::Float)
                    .collect();
                for &i in seeds.ints.iter().take(3) {
                    let f = i as f64;
                    if !out
                        .iter()
                        .any(|w| matches!(w, WitnessVal::Float(x) if (*x - f).abs() < 1e-12))
                    {
                        out.push(WitnessVal::Float(f));
                    }
                }
                out
            }
            ParamTypeKind::Str { .. } => {
                seeds.strs.iter().take(6).cloned().map(WitnessVal::Str).collect()
            }
            ParamTypeKind::SliceInt { .. } => {
                let e0 = seeds.ints.first().copied().unwrap_or(0);
                let e1 = seeds.ints.get(1).copied().unwrap_or(1);
                let e2 = seeds.ints.get(2).copied().unwrap_or(2);
                vec![
                    WitnessVal::SliceInt(vec![]),
                    WitnessVal::SliceInt(vec![e0]),
                    WitnessVal::SliceInt(vec![e0, e1]),
                    WitnessVal::SliceInt(vec![e1, e0]),
                    WitnessVal::SliceInt(vec![e0, e1, e2]),
                ]
            }
            ParamTypeKind::SliceStr { .. } => {
                let e0 = seeds.strs.first().cloned().unwrap_or_default();
                let e1 = seeds
                    .strs
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| "a".to_string());
                vec![
                    WitnessVal::SliceStr(vec![]),
                    WitnessVal::SliceStr(vec![e0.clone()]),
                    WitnessVal::SliceStr(vec![e0, e1]),
                ]
            }
            ParamTypeKind::SliceBool { .. } => vec![
                WitnessVal::SliceBool(vec![]),
                WitnessVal::SliceBool(vec![false]),
                WitnessVal::SliceBool(vec![true]),
                WitnessVal::SliceBool(vec![true, false]),
            ],
            ParamTypeKind::SliceFloat { .. } => {
                let e0 = seeds.floats.first().copied().unwrap_or(0.0);
                let e1 = seeds.floats.get(1).copied().unwrap_or(1.5);
                vec![
                    WitnessVal::SliceFloat(vec![]),
                    WitnessVal::SliceFloat(vec![e0]),
                    WitnessVal::SliceFloat(vec![e0, e1]),
                ]
            }
            ParamTypeKind::Any => {
                let mut out: Vec<WitnessVal> = seeds
                    .ints
                    .iter()
                    .take(5)
                    .copied()
                    .map(WitnessVal::Int)
                    .collect();
                out.push(WitnessVal::Bool(false));
                out.push(WitnessVal::Bool(true));
                for s in seeds.strs.iter().take(2) {
                    out.push(WitnessVal::Str(s.clone()));
                }
                out
            }
        })
        .collect()
}

fn push_seed_int(ints: &mut Vec<i64>, seen: &mut HashSet<i64>, v: i64) {
    if v.unsigned_abs() <= MAX_HARVESTED_MAGNITUDE as u64 && seen.insert(v) && ints.len() < 16 {
        ints.push(v);
    }
}

fn push_seed_float(floats: &mut Vec<f64>, v: f64) {
    if v.is_finite()
        && v.abs() <= MAX_HARVESTED_MAGNITUDE as f64
        && floats.len() < 16
        && !floats.iter().any(|&f| (f - v).abs() < 1e-12)
    {
        floats.push(v);
    }
}

fn push_seed_str(strs: &mut Vec<String>, s: String) {
    if s.len() <= 32
        && !s.chars().any(|c| c.is_control() && c != '\t')
        && strs.len() < 6
        && !strs.contains(&s)
    {
        strs.push(s);
    }
}

fn strip_rust_num_suffix(raw: &str) -> &str {
    for suf in [
        "i128", "u128", "isize", "usize", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
        "f64", "f32",
    ] {
        if let Some(stripped) = raw.strip_suffix(suf)
            && !stripped.is_empty()
        {
            return stripped;
        }
    }
    raw
}

pub(super) fn unquote_simple_literal(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() < 2 {
        return None;
    }
    let bytes = t.as_bytes();
    let q = bytes[0];
    if (q == b'"' || q == b'\'' || q == b'`') && bytes[t.len() - 1] == q {
        let inner = &t[1..t.len() - 1];
        if inner.contains('\\') || inner.contains('\n') || inner.contains('\r') {
            return None;
        }
        return Some(inner.to_string());
    }
    None
}

pub(super) fn harvest_polyglot_seeds(fn_node: Node<'_>, src: &str, lang: &str) -> PolyglotSeeds {
    let mut ints: Vec<i64> = Vec::new();
    let mut seen_ints: HashSet<i64> = HashSet::new();
    let mut floats: Vec<f64> = Vec::new();
    let mut strs: Vec<String> = Vec::new();

    let mut stack = vec![fn_node];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(k, "unary_expression" | "negative_literal") {
            let txt = node_text(node, src).replace(' ', "");
            if let Some(rest) = txt.strip_prefix('-') {
                let clean = strip_rust_num_suffix(&rest.replace('_', "")).to_string();
                if let Ok(n) = clean.parse::<i64>() {
                    let neg = n.saturating_neg();
                    push_seed_int(&mut ints, &mut seen_ints, neg);
                    push_seed_int(&mut ints, &mut seen_ints, neg.saturating_sub(1));
                    push_seed_int(&mut ints, &mut seen_ints, neg.saturating_add(1));
                    continue;
                } else if let Ok(f) = clean.parse::<f64>() {
                    let neg = -f;
                    push_seed_float(&mut floats, neg);
                    push_seed_float(&mut floats, neg - 1.0);
                    push_seed_float(&mut floats, neg + 1.0);
                    continue;
                }
            }
        } else if matches!(
            k,
            "number" | "int_literal" | "float_literal" | "integer_literal"
        ) {
            let raw_no_us = node_text(node, src).trim().replace('_', "");
            let clean = if lang == "rust" {
                strip_rust_num_suffix(&raw_no_us)
            } else {
                raw_no_us.as_str()
            };
            if let Ok(n) = clean.parse::<i64>() {
                push_seed_int(&mut ints, &mut seen_ints, n);
                push_seed_int(&mut ints, &mut seen_ints, n.saturating_sub(1));
                push_seed_int(&mut ints, &mut seen_ints, n.saturating_add(1));
            } else if let Ok(f) = clean.parse::<f64>() {
                push_seed_float(&mut floats, f);
                push_seed_float(&mut floats, f - 1.0);
                push_seed_float(&mut floats, f + 1.0);
            }
        } else if matches!(
            k,
            "string"
                | "string_literal"
                | "interpreted_string_literal"
                | "raw_string_literal"
        ) && let Some(s) = unquote_simple_literal(node_text(node, src))
        {
            push_seed_str(&mut strs, s);
        }

        let mut cur = node.walk();
        let mut children: Vec<Node<'_>> = node.named_children(&mut cur).collect();
        children.reverse();
        for ch in children {
            stack.push(ch);
        }
    }

    for base_i in [0, 1, -1, 2] {
        push_seed_int(&mut ints, &mut seen_ints, base_i);
    }
    for base_f in [0.0, 1.0, -1.0, 0.5] {
        push_seed_float(&mut floats, base_f);
    }
    for base_s in ["", " ", "other"] {
        push_seed_str(&mut strs, base_s.to_string());
    }
    PolyglotSeeds { ints, floats, strs }
}

// ---------------------------------------------------------------------------
// JavaScript & TypeScript Analyzer + Tree-sitter Export Normalizer
// ---------------------------------------------------------------------------

const JS_BANNED_IDENTS: &[&str] = &[
    "fs",
    "child_process",
    "http",
    "https",
    "net",
    "tls",
    "dgram",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "process",
    "eval",
    "Function",
    "Date",
    "crypto",
    "localStorage",
    "sessionStorage",
    "window",
    "document",
    "global",
    "globalThis",
    "Deno",
    "Bun",
    "setTimeout",
    "setInterval",
    "setImmediate",
    "Reflect",
    "Proxy",
    "require",
    "Buffer",
    "Worker",
    "console",
    "performance",
];

pub(super) const BANNED_PARAM_SUBSTRS: &[&str] = &[
    "path", "file", "dir", "url", "uri", "conn", "session", "db", "client", "request", "socket",
    "ctx", "context", "writer", "reader", "stream",
];

/// Strips leading UTF-8 BOM and blanks any `#!...` shebang line with ASCII spaces (preserving
/// `\n` / `\r` so 1-based Tree-sitter line numbers stay 100% aligned with `FunctionSpan`).
pub(super) fn strip_bom_and_shebang(src: &str) -> String {
    let no_bom = src.strip_prefix('\u{feff}').unwrap_or(src);
    if !no_bom.starts_with("#!") {
        return no_bom.to_string();
    }
    let mut bytes = no_bom.as_bytes().to_vec();
    for b in &mut bytes {
        if *b == b'\n' || *b == b'\r' {
            break;
        }
        *b = b' ';
    }
    String::from_utf8(bytes).unwrap_or_else(|_| no_bom.to_string())
}

fn js_tree_has_disqualifying_module_nodes(root: Node<'_>, src: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(
            k,
            "jsx_element"
                | "jsx_self_closing_element"
                | "jsx_fragment"
                | "enum_declaration"
                | "internal_module"
                | "namespace_import"
        ) {
            return true;
        }
        if k == "import_statement" {
            let txt = node_text(node, src).trim_start();
            if !txt.starts_with("import type ") && !txt.starts_with("import type{") {
                return true;
            }
        }
        if k == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
        {
            let fk = func.kind();
            let ft = node_text(func, src).trim();
            if fk == "import" || ft == "require" {
                return true;
            }
        }
        // Reject module-wide non-determinism or banned env/I/O globals (e.g. top-level `const SALT = Math.random()`).
        if k == "member_expression" {
            let txt: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if txt == "Math.random" {
                return true;
            }
        }
        if k == "identifier" {
            let id = node_text(node, src);
            if JS_BANNED_IDENTS.contains(&id) {
                return true;
            }
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

/// Collects top-level mutable (`let` / `var`) variable names declared at module scope so pure
/// Tier-A rejects functions reading/mutating module-level mutable state across calls.
fn collect_js_top_level_mutable_bindings(root: Node<'_>, src: &str, target_name: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = root.walk();
    for top in root.named_children(&mut cur) {
        let decl_node = if top.kind() == "export_statement" {
            top.child_by_field_name("declaration")
        } else {
            Some(top)
        };
        let Some(decl) = decl_node else { continue };
        let txt = node_text(decl, src).trim_start();
        let is_mutable = decl.kind() == "variable_declaration"
            || (decl.kind() == "lexical_declaration"
                && (txt.starts_with("let ") || txt.starts_with("let\t")));
        if !is_mutable {
            continue;
        }
        let mut dcur = decl.walk();
        for ch in decl.named_children(&mut dcur) {
            if ch.kind() == "variable_declarator"
                && let Some(n) = ch.child_by_field_name("name")
            {
                let nm = node_text(n, src).trim();
                if !nm.is_empty() && nm != target_name {
                    out.insert(nm.to_string());
                }
            }
        }
    }
    out
}

fn js_body_is_impure(fn_node: Node<'_>, src: &str, mutable_globals: &HashSet<String>) -> bool {
    let header = node_text(fn_node, src).trim_start();
    if header.starts_with("async ") || header.starts_with("async(") || header.starts_with("async\t")
    {
        return true;
    }
    if matches!(
        fn_node.kind(),
        "generator_function" | "generator_function_declaration" | "method_definition"
    ) {
        return true;
    }
    let mut stack = vec![fn_node];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(k, "this" | "super" | "await_expression" | "yield_expression" | "import") {
            return true;
        }
        if k == "member_expression" {
            let txt: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if txt == "Math.random"
                || txt.contains("constructor")
                || txt.contains("__proto__")
                || txt.contains("prototype")
            {
                return true;
            }
        }
        if k == "identifier" {
            let id = node_text(node, src);
            if JS_BANNED_IDENTS.contains(&id) || mutable_globals.contains(id) {
                return true;
            }
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

fn parse_ts_type_annotation(type_text: &str) -> Option<ParamTypeKind> {
    let t = type_text.trim().trim_start_matches(':').trim();
    match t {
        "boolean" => Some(ParamTypeKind::Bool),
        "number" => Some(ParamTypeKind::JsNumber),
        "string" => Some(ParamTypeKind::Str { owned: true }),
        "number[]" | "Array<number>" | "readonly number[]" => Some(ParamTypeKind::SliceInt {
            elem_ty: "number".to_string(),
            owned: true,
        }),
        "string[]" | "Array<string>" | "readonly string[]" => {
            Some(ParamTypeKind::SliceStr { owned: true })
        }
        "boolean[]" | "Array<boolean>" | "readonly boolean[]" => {
            Some(ParamTypeKind::SliceBool { owned: true })
        }
        "any" | "unknown" => Some(ParamTypeKind::Any),
        _ => None,
    }
}

fn infer_untyped_js_param_kind(param_name: &str, body: Node<'_>, src: &str) -> ParamTypeKind {
    let low = param_name.to_ascii_lowercase();
    let looks_bool_name = low.starts_with("is_")
        || low.starts_with("has_")
        || low.starts_with("can_")
        || low.starts_with("allow_")
        || low.starts_with("enable_")
        || low.starts_with("active")
        || param_name.starts_with("is")
            && param_name.chars().nth(2).is_some_and(|c| c.is_ascii_uppercase())
        || param_name.starts_with("has")
            && param_name.chars().nth(3).is_some_and(|c| c.is_ascii_uppercase())
        || param_name.starts_with("can")
            && param_name.chars().nth(3).is_some_and(|c| c.is_ascii_uppercase());

    let mut bool_hits = usize::from(looks_bool_name);
    let mut num_hits = 0usize;
    let mut str_hits = 0usize;

    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if k == "binary_expression"
            && let (Some(l), Some(op), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("operator"),
                node.child_by_field_name("right"),
            )
        {
            let lt = node_text(l, src).trim();
            let rt = node_text(r, src).trim();
            let op_t = node_text(op, src).trim();
            if lt == param_name || rt == param_name {
                let other = if lt == param_name { r } else { l };
                let ok = other.kind();
                if matches!(op_t, "&&" | "||") {
                    bool_hits += 2;
                } else if matches!(op_t, "-" | "*" | "/" | "%" | "<" | "<=" | ">" | ">=") {
                    num_hits += 2;
                } else if op_t == "+" {
                    if matches!(ok, "string" | "template_string") {
                        str_hits += 2;
                    } else if ok == "number" {
                        num_hits += 2;
                    }
                } else if matches!(op_t, "===" | "!==" | "==" | "!=") {
                    if ok == "number" {
                        num_hits += 2;
                    } else if matches!(ok, "string" | "template_string") {
                        str_hits += 2;
                    } else if matches!(ok, "true" | "false") {
                        bool_hits += 2;
                    }
                }
            }
        } else if k == "unary_expression"
            && node_text(node, src).trim().starts_with('!')
            && node
                .child_by_field_name("argument")
                .is_some_and(|a| node_text(a, src).trim() == param_name)
        {
            bool_hits += 2;
        } else if k == "member_expression"
            && node
                .child_by_field_name("object")
                .is_some_and(|o| node_text(o, src).trim() == param_name)
            && let Some(prop) = node.child_by_field_name("property")
            && matches!(
                node_text(prop, src),
                "startsWith" | "endsWith" | "includes" | "trim" | "toLowerCase" | "toUpperCase"
            )
        {
            str_hits += 2;
        }

        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push(ch);
        }
    }

    if num_hits > 0 && num_hits >= bool_hits && num_hits >= str_hits {
        ParamTypeKind::JsNumber
    } else if bool_hits > 0 && bool_hits >= str_hits {
        ParamTypeKind::Bool
    } else if str_hits > 0 {
        ParamTypeKind::Str { owned: true }
    } else {
        ParamTypeKind::Any
    }
}

fn extract_js_ts_params(
    fn_node: Node<'_>,
    body: Node<'_>,
    src: &str,
) -> Option<Vec<PolyglotParam>> {
    let mut out = Vec::new();
    if let Some(single) = fn_node.child_by_field_name("parameter") {
        if single.kind() != "identifier" {
            return None;
        }
        let name = node_text(single, src).trim().to_string();
        if !is_valid_ascii_ident(&name, true)
            || BANNED_PARAM_SUBSTRS
                .iter()
                .any(|sub| name.to_ascii_lowercase().contains(sub))
        {
            return None;
        }
        let kind = infer_untyped_js_param_kind(&name, body, src);
        out.push(PolyglotParam { name, kind });
        return Some(out);
    }

    let params_node = fn_node.child_by_field_name("parameters")?;
    let mut cur = params_node.walk();
    for ch in params_node.named_children(&mut cur) {
        let (ident_node, type_node) = match ch.kind() {
            "identifier" => (ch, None),
            "assignment_pattern" => (ch.child_by_field_name("left")?, None),
            "required_parameter" | "optional_parameter" => {
                let pat = ch.child_by_field_name("pattern")?;
                let ty = ch.child_by_field_name("type");
                (pat, ty)
            }
            _ => return None,
        };
        let actual_ident = if ident_node.kind() == "assignment_pattern" {
            ident_node.child_by_field_name("left")?
        } else {
            ident_node
        };
        if actual_ident.kind() != "identifier" {
            return None;
        }
        let name = node_text(actual_ident, src).trim().to_string();
        if !is_valid_ascii_ident(&name, true)
            || BANNED_PARAM_SUBSTRS
                .iter()
                .any(|sub| name.to_ascii_lowercase().contains(sub))
        {
            return None;
        }
        let kind = if let Some(tn) = type_node {
            parse_ts_type_annotation(node_text(tn, src))?
        } else {
            infer_untyped_js_param_kind(&name, body, src)
        };
        out.push(PolyglotParam { name, kind });
        if out.len() > MAX_WITNESS_PARAMS {
            return None;
        }
    }
    Some(out)
}

fn find_js_ts_fn_node<'a>(
    root: Node<'a>,
    src: &str,
    short_name: &str,
    matched_fn: &FunctionSpan,
) -> Option<Node<'a>> {
    let mut best = None;
    find_fn_ast_node(root, matched_fn.start, matched_fn.end, &mut best);
    let (_, _, node) = best?;
    let direct_match = node
        .child_by_field_name("name")
        .is_some_and(|n| node_text(n, src).trim() == short_name);
    let var_match = node
        .parent()
        .filter(|p| p.kind() == "variable_declarator")
        .and_then(|p| p.child_by_field_name("name"))
        .is_some_and(|n| node_text(n, src).trim() == short_name);
    if !direct_match && !var_match {
        return None;
    }
    let mut anc = node.parent();
    while let Some(p) = anc {
        if matches!(
            p.kind(),
            "class_declaration"
                | "class"
                | "class_body"
                | "method_definition"
                | "function_declaration"
                | "arrow_function"
                | "function_expression"
        ) {
            return None;
        }
        anc = p.parent();
    }
    Some(node)
}

/// Rewrites top-level ESM `export` / `export default` / `export { ... }` via Tree-sitter byte
/// ranges (never regex!) so pure source runs inside classic Node `vm.Script` + `stripTypeScriptTypes`.
pub(super) fn normalize_js_ts_exports_for_vm(
    src: &str,
    rel_path: &str,
    lang: &str,
) -> Option<String> {
    let clean = strip_bom_and_shebang(src);
    let (tree, _) = parse_core4_tree(&clean, rel_path, lang)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }

    let mut erase_ranges: Vec<(usize, usize)> = Vec::new();
    let mut cur = root.walk();
    for top in root.named_children(&mut cur) {
        if top.kind() == "import_statement" {
            erase_ranges.push((top.start_byte(), top.end_byte()));
            continue;
        }
        if top.kind() != "export_statement" {
            continue;
        }
        if let Some(decl) = top.child_by_field_name("declaration") {
            erase_ranges.push((top.start_byte(), decl.start_byte()));
        } else {
            let txt = node_text(top, &clean).trim_start();
            if txt.starts_with("export default") {
                return None;
            }
            erase_ranges.push((top.start_byte(), top.end_byte()));
        }
    }

    erase_ranges.sort_by_key(|r| r.0);
    let mut bytes = clean.as_bytes().to_vec();
    for (s, e) in erase_ranges {
        if s < e && e <= bytes.len() {
            for b in &mut bytes[s..e] {
                if *b != b'\n' && *b != b'\r' {
                    *b = b' ';
                }
            }
        }
    }
    String::from_utf8(bytes).ok()
}

pub(super) fn analyze_js_ts_target(
    original_code: &str,
    rel_path: &str,
    lang: &str,
    matched_fn: &FunctionSpan,
) -> Option<PolyglotFnSpec> {
    let lower_path = rel_path.to_ascii_lowercase();
    if lower_path.ends_with(".tsx") || lower_path.ends_with(".jsx") {
        return None;
    }
    let short_name = matched_fn
        .name
        .split('.')
        .next_back()
        .unwrap_or(&matched_fn.name)
        .trim()
        .to_string();
    if !is_valid_ascii_ident(&short_name, true) {
        return None;
    }

    let clean = strip_bom_and_shebang(original_code);
    let (tree, _) = parse_core4_tree(&clean, rel_path, lang)?;
    let root = tree.root_node();
    if root.has_error() || js_tree_has_disqualifying_module_nodes(root, &clean) {
        return None;
    }
    let fn_node = find_js_ts_fn_node(root, &clean, &short_name, matched_fn)?;
    let mutable_globals = collect_js_top_level_mutable_bindings(root, &clean, &short_name);
    if js_body_is_impure(fn_node, &clean, &mutable_globals) {
        return None;
    }
    let body = fn_node.child_by_field_name("body")?;
    let params = extract_js_ts_params(fn_node, body, &clean)?;
    let seeds = harvest_polyglot_seeds(fn_node, &clean, lang);
    Some(PolyglotFnSpec {
        short_name,
        params,
        return_kind: ReturnTypeKind::AnyJs,
        seeds,
        go_package: None,
        go_imports: Vec::new(),
        rust_insert_offset: 0,
    })
}
