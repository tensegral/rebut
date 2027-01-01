//! Rust Tree-sitter 0.23 purity gate, workspace `Cargo.toml` safety checker, type/signature
//! parser, and mutant function-span extractor (`<= 5/6` internal fan-out).

use super::common::{MAX_WITNESS_PARAMS, is_valid_ascii_ident};
pub(super) use super::polyglot_ast::{
    ParamTypeKind, PolyglotFnSpec, ReturnTypeKind, build_param_pools,
};
use super::polyglot_ast::{
    BANNED_PARAM_SUBSTRS, IntBounds, PolyglotParam, harvest_polyglot_seeds,
};
use crate::analyzers::mutation::ast_util::{
    find_fn_ast_node, is_rust_no_std, parse_core4_tree,
};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use tree_sitter::Node;

const RUST_BANNED_IDENTS: &[&str] = &[
    "fs",
    "net",
    "process",
    "env",
    "io",
    "time",
    "thread",
    "Command",
    "File",
    "OpenOptions",
    "TcpStream",
    "UdpSocket",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell",
    "OnceLock",
    "LazyLock",
    "SystemTime",
    "Instant",
    "stdin",
    "stdout",
    "stderr",
    "println",
    "eprintln",
    "print",
    "eprint",
    "dbg",
    "transmute",
    "HashMap",
    "HashSet",
    "RandomState",
    "AtomicBool",
    "AtomicIsize",
    "AtomicUsize",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicPtr",
    "Once",
    "OnceCell",
    "rand",
    "Rng",
    "fastrand",
    "getrandom",
];

const RUST_ALLOWED_PURE_MACROS: &[&str] = &["format", "vec", "matches"];
const RUST_ALLOWED_FREE_CALLS: &[&str] = &["Some", "None", "Ok", "Err"];

fn parse_rust_param_type(ty: &str) -> Option<ParamTypeKind> {
    let t: String = ty.chars().filter(|c| !c.is_whitespace()).collect();
    let int_bounds = match t.as_str() {
        "i64" | "isize" | "i128" => Some(IntBounds::I64),
        "i32" => Some(IntBounds {
            min: i32::MIN as i128,
            max: i32::MAX as i128,
        }),
        "i16" => Some(IntBounds {
            min: i16::MIN as i128,
            max: i16::MAX as i128,
        }),
        "i8" => Some(IntBounds {
            min: i8::MIN as i128,
            max: i8::MAX as i128,
        }),
        "u64" | "usize" | "u128" => Some(IntBounds {
            min: 0,
            max: i64::MAX as i128,
        }),
        "u32" => Some(IntBounds {
            min: 0,
            max: u32::MAX as i128,
        }),
        "u16" => Some(IntBounds {
            min: 0,
            max: u16::MAX as i128,
        }),
        "u8" => Some(IntBounds {
            min: 0,
            max: u8::MAX as i128,
        }),
        _ => None,
    };
    if let Some(b) = int_bounds {
        return Some(ParamTypeKind::Int(b, t));
    }
    match t.as_str() {
        "bool" => Some(ParamTypeKind::Bool),
        "f32" | "f64" => Some(ParamTypeKind::Float(t)),
        "&str" => Some(ParamTypeKind::Str { owned: false }),
        "String" => Some(ParamTypeKind::Str { owned: true }),
        "&[i32]" => Some(ParamTypeKind::SliceInt {
            elem_ty: "i32".to_string(),
            owned: false,
        }),
        "Vec<i32>" => Some(ParamTypeKind::SliceInt {
            elem_ty: "i32".to_string(),
            owned: true,
        }),
        "&[i64]" => Some(ParamTypeKind::SliceInt {
            elem_ty: "i64".to_string(),
            owned: false,
        }),
        "Vec<i64>" => Some(ParamTypeKind::SliceInt {
            elem_ty: "i64".to_string(),
            owned: true,
        }),
        _ => None,
    }
}

fn is_rust_str_ref(t: &str) -> bool {
    if t == "&str" {
        return true;
    }
    let Some(rest) = t.strip_prefix("&'") else {
        return false;
    };
    let Some(lt) = rest.strip_suffix("str") else {
        return false;
    };
    !lt.is_empty() && lt.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_rust_return_kind(fn_node: Node<'_>, src: &str) -> Option<ReturnTypeKind> {
    let ret = fn_node.child_by_field_name("return_type")?;
    let t: String = node_text(ret, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if t == "()" || t.is_empty() {
        return None;
    }
    if is_rust_str_ref(&t) {
        return Some(ReturnTypeKind::RustStr);
    }
    let is_prim = |s: &str| {
        matches!(
            s,
            "bool"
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
                | "char"
                | "String"
        )
    };
    if is_prim(&t) {
        return Some(ReturnTypeKind::RustPrim { is_float: false });
    }
    if matches!(t.as_str(), "f32" | "f64") {
        return Some(ReturnTypeKind::RustPrim { is_float: true });
    }
    if let Some(inner) = t.strip_prefix("Option<").and_then(|s| s.strip_suffix('>')) {
        if matches!(inner, "f32" | "f64") {
            return Some(ReturnTypeKind::RustOption { is_float: true });
        }
        if is_prim(inner) || is_rust_str_ref(inner) {
            return Some(ReturnTypeKind::RustOption { is_float: false });
        }
    }
    if let Some(inner) = t.strip_prefix("Result<").and_then(|s| s.strip_suffix('>'))
        && let Some((ok_ty, _err_ty)) = inner.split_once(',')
    {
        if matches!(ok_ty, "f32" | "f64") {
            return Some(ReturnTypeKind::RustResult { is_float: true });
        }
        if is_prim(ok_ty) || is_rust_str_ref(ok_ty) {
            return Some(ReturnTypeKind::RustResult { is_float: false });
        }
    }
    None
}

fn toml_has_dev_or_test_panic_abort(toml_txt: &str) -> bool {
    let Ok(val) = toml::from_str::<toml::Value>(toml_txt) else {
        return false;
    };
    let Some(profile) = val.get("profile").and_then(toml::Value::as_table) else {
        return false;
    };
    for sect in ["dev", "test"] {
        if profile
            .get(sect)
            .and_then(|p| p.get("panic"))
            .and_then(toml::Value::as_str)
            == Some("abort")
        {
            return true;
        }
    }
    false
}

fn rust_crate_disqualified(original_code: &str, sandbox_root: &Path, safe_source_rel: &str) -> bool {
    if is_rust_no_std(original_code) {
        return true;
    }
    let file_abs = sandbox_root.join(safe_source_rel);
    let mut cur = file_abs.parent();
    let mut checked_nearest_crate_root = false;
    while let Some(dir) = cur {
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Ok(toml_txt) = fs::read_to_string(&cargo_toml)
                && toml_has_dev_or_test_panic_abort(&toml_txt)
            {
                return true;
            }
            if !checked_nearest_crate_root {
                checked_nearest_crate_root = true;
                for entry in ["src/lib.rs", "src/main.rs"] {
                    if let Ok(root_src) = fs::read_to_string(dir.join(entry))
                        && is_rust_no_std(&root_src)
                    {
                        return true;
                    }
                }
            }
        }
        if dir == sandbox_root || !dir.starts_with(sandbox_root) {
            break;
        }
        cur = dir.parent();
    }
    false
}

fn rust_item_has_disqualifying_preceding_attrs(item_node: Node<'_>, src: &str) -> bool {
    let mut prev = item_node.prev_named_sibling();
    while let Some(p) = prev {
        match p.kind() {
            "line_comment" | "block_comment" => {
                prev = p.prev_named_sibling();
            }
            "attribute_item" => {
                let txt = node_text(p, src);
                if txt.contains("no_mangle")
                    || txt.contains("export_name")
                    || txt.contains("cfg(")
                    || txt.contains("cfg_attr(")
                {
                    return true;
                }
                prev = p.prev_named_sibling();
            }
            _ => break,
        }
    }
    false
}

fn collect_rust_file_statics(root: Node<'_>, src: &str) -> HashSet<String> {
    let mut statics = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "static_item"
            && let Some(nm) = n.child_by_field_name("name")
        {
            statics.insert(node_text(nm, src).trim().to_string());
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    statics
}

fn rust_fn_body_is_impure(
    fn_node: Node<'_>,
    src: &str,
    short_name: &str,
    file_statics: &HashSet<String>,
) -> bool {
    // In `tree-sitter-rust 0.23.3`, `function_modifiers` is a positional child (NOT a named field!).
    let mut mcur = fn_node.walk();
    for ch in fn_node.children(&mut mcur) {
        if ch.kind() == "function_modifiers" {
            let mt = node_text(ch, src);
            if mt
                .split_whitespace()
                .any(|tok| matches!(tok, "async" | "unsafe" | "extern"))
            {
                return true;
            }
        }
    }
    let mut stack = vec![fn_node];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(
            k,
            "unsafe_block"
                | "await_expression"
                | "abstract_type"
                | "self_parameter"
                | "inner_attribute_item"
                | "macro_definition"
        ) {
            return true;
        }
        if k == "macro_invocation"
            && let Some(mac) = node.child_by_field_name("macro")
        {
            let mname = node_text(mac, src).trim();
            if !RUST_ALLOWED_PURE_MACROS.contains(&mname) {
                return true;
            }
        }
        if k == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
        {
            match func.kind() {
                "identifier" => {
                    let callee = node_text(func, src).trim();
                    if callee == short_name || !RUST_ALLOWED_FREE_CALLS.contains(&callee) {
                        return true;
                    }
                }
                "scoped_identifier" => {
                    let full = node_text(func, src).trim();
                    let allowed_prefix = full.starts_with("String::")
                        || full.starts_with("Option::")
                        || full.starts_with("Result::")
                        || full.starts_with("std::cmp::")
                        || full.starts_with("core::cmp::");
                    if !allowed_prefix {
                        return true;
                    }
                }
                "field_expression" => {}
                _ => return true,
            }
        }
        if k == "identifier" {
            let id = node_text(node, src);
            if RUST_BANNED_IDENTS.contains(&id) || file_statics.contains(id) {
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

pub(super) fn analyze_rust_target(
    original_code: &str,
    sandbox_root: &Path,
    safe_source_rel: &str,
    matched_fn: &FunctionSpan,
) -> Option<PolyglotFnSpec> {
    if rust_crate_disqualified(original_code, sandbox_root, safe_source_rel) {
        return None;
    }
    let short_name = matched_fn
        .name
        .rsplit("::")
        .next()
        .and_then(|s| s.rsplit('.').next())
        .unwrap_or(&matched_fn.name)
        .trim()
        .to_string();
    if !is_valid_ascii_ident(&short_name, false) {
        return None;
    }

    let (tree, _) = parse_core4_tree(original_code, safe_source_rel, "rust")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut best = None;
    find_fn_ast_node(root, matched_fn.start, matched_fn.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() != "function_item"
        || fn_node.child_by_field_name("type_parameters").is_some()
        || fn_node
            .child_by_field_name("name")
            .is_none_or(|n| node_text(n, original_code).trim() != short_name)
    {
        return None;
    }
    if rust_item_has_disqualifying_preceding_attrs(fn_node, original_code) {
        return None;
    }

    let parent = fn_node.parent()?;
    let rust_insert_offset = if parent.kind() == "source_file" {
        original_code.len()
    } else if parent.kind() == "declaration_list"
        && let Some(mod_item) = parent.parent().filter(|gp| gp.kind() == "mod_item")
    {
        if rust_item_has_disqualifying_preceding_attrs(mod_item, original_code) {
            return None;
        }
        parent.end_byte().saturating_sub(1)
    } else {
        return None;
    };

    let mut anc = Some(parent);
    while let Some(a) = anc {
        if matches!(a.kind(), "impl_item" | "trait_item" | "function_item" | "block") {
            return None;
        }
        anc = a.parent();
    }

    let file_statics = collect_rust_file_statics(root, original_code);
    if rust_fn_body_is_impure(fn_node, original_code, &short_name, &file_statics) {
        return None;
    }

    let params_node = fn_node.child_by_field_name("parameters")?;
    let mut params = Vec::new();
    let mut pcur = params_node.walk();
    for ch in params_node.named_children(&mut pcur) {
        if ch.kind() != "parameter" {
            return None;
        }
        let pat = ch.child_by_field_name("pattern")?;
        let raw_pat = node_text(pat, original_code).trim();
        let clean_name = raw_pat
            .strip_prefix("mut ")
            .or_else(|| raw_pat.strip_prefix("mut\t"))
            .unwrap_or(raw_pat)
            .trim();
        if !is_valid_ascii_ident(clean_name, false)
            || BANNED_PARAM_SUBSTRS
                .iter()
                .any(|sub| clean_name.to_ascii_lowercase().contains(sub))
        {
            return None;
        }
        let ty_node = ch.child_by_field_name("type")?;
        let ty_txt = node_text(ty_node, original_code);
        if ty_txt.contains("&mut") {
            return None;
        }
        let kind = parse_rust_param_type(ty_txt)?;
        params.push(PolyglotParam {
            name: clean_name.to_string(),
            kind,
        });
        if params.len() > MAX_WITNESS_PARAMS {
            return None;
        }
    }

    let return_kind = parse_rust_return_kind(fn_node, original_code)?;
    let seeds = harvest_polyglot_seeds(fn_node, original_code, "rust");

    Some(PolyglotFnSpec {
        short_name,
        params,
        return_kind,
        seeds,
        go_package: None,
        go_imports: Vec::new(),
        rust_insert_offset,
    })
}

pub(super) fn extract_rust_mutant_fn_renamed(
    mut_source: &str,
    rel_path: &str,
    short_name: &str,
    matched_fn: &FunctionSpan,
    new_name: &str,
) -> Option<String> {
    let (tree, _) = parse_core4_tree(mut_source, rel_path, "rust")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut best = None;
    find_fn_ast_node(root, matched_fn.start, matched_fn.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() != "function_item" {
        return None;
    }
    let name_node = fn_node.child_by_field_name("name")?;
    if node_text(name_node, mut_source).trim() != short_name {
        return None;
    }
    let body_node = fn_node.child_by_field_name("body")?;
    let n_start = name_node.start_byte();
    let n_end = name_node.end_byte();
    let fn_end = fn_node.end_byte();
    if n_start < fn_node.start_byte() || n_end > body_node.start_byte() || fn_end > mut_source.len()
    {
        return None;
    }
    let mut out = String::with_capacity(fn_end - fn_node.start_byte() + new_name.len() + 16);
    out.push_str("fn ");
    out.push_str(new_name);
    out.push_str(&mut_source[n_end..fn_end]);
    Some(out)
}
