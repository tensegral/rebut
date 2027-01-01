//! Go Tree-sitter 0.23 purity gate, sibling `*.go` AST auditor, type/signature parser,
//! and mutant function-span extractor (`<= 5/6` internal fan-out).

use super::common::{MAX_WITNESS_PARAMS, is_valid_ascii_ident};
pub(super) use super::polyglot_ast::{
    GoImportSpec, ParamTypeKind, PolyglotFnSpec, ReturnTypeKind, build_param_pools,
};
use super::polyglot_ast::{
    BANNED_PARAM_SUBSTRS, IntBounds, PolyglotParam, harvest_polyglot_seeds,
    unquote_simple_literal,
};
use crate::analyzers::mutation::ast_util::{find_fn_ast_node, parse_core4_tree};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use tree_sitter::Node;

// Note: `"maps"` is intentionally excluded because Go randomizes map iteration order (`B-5`).
const GO_ALLOWED_PURE_STDLIB: &[&str] = &[
    "strings",
    "strconv",
    "sort",
    "unicode",
    "unicode/utf8",
    "slices",
    "math",
    "math/bits",
    "bytes",
    "cmp",
    "errors",
    "fmt",
    "regexp",
    "path",
];

const GO_ALLOWED_FMT_FUNCS: &[&str] = &[
    "Sprint", "Sprintf", "Sprintln", "Errorf", "Append", "Appendf", "Appendln",
];

const GO_RESERVED_HARNESS_ALIASES: &[&str] = &[
    "_rjson", "_rfmt", "_rmath", "_ros", "_rreflect", "_rtesting", "_rtime",
];

const GO_ALLOWED_BUILTINS: &[&str] = &[
    "len", "cap", "min", "max", "append", "copy", "make", "new", "int", "int8", "int16", "int32",
    "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune", "float32",
    "float64", "string", "bool",
];

fn parse_go_type(ty: &str) -> Option<ParamTypeKind> {
    let t = ty.trim();
    let int_bounds = match t {
        "int" | "int64" => Some(IntBounds::I64),
        "int32" | "rune" => Some(IntBounds {
            min: i32::MIN as i128,
            max: i32::MAX as i128,
        }),
        "int16" => Some(IntBounds {
            min: i16::MIN as i128,
            max: i16::MAX as i128,
        }),
        "int8" => Some(IntBounds {
            min: i8::MIN as i128,
            max: i8::MAX as i128,
        }),
        "uint" | "uint64" | "uintptr" => Some(IntBounds {
            min: 0,
            max: i64::MAX as i128,
        }),
        "uint32" => Some(IntBounds {
            min: 0,
            max: u32::MAX as i128,
        }),
        "uint16" => Some(IntBounds {
            min: 0,
            max: u16::MAX as i128,
        }),
        "uint8" | "byte" => Some(IntBounds {
            min: 0,
            max: u8::MAX as i128,
        }),
        _ => None,
    };
    if let Some(b) = int_bounds {
        return Some(ParamTypeKind::Int(b, t.to_string()));
    }
    match t {
        "bool" => Some(ParamTypeKind::Bool),
        "float32" | "float64" => Some(ParamTypeKind::Float(t.to_string())),
        "string" => Some(ParamTypeKind::Str { owned: true }),
        "[]int" => Some(ParamTypeKind::SliceInt {
            elem_ty: "int".to_string(),
            owned: true,
        }),
        "[]string" => Some(ParamTypeKind::SliceStr { owned: true }),
        "[]bool" => Some(ParamTypeKind::SliceBool { owned: true }),
        "[]float64" => Some(ParamTypeKind::SliceFloat {
            elem_ty: "float64".to_string(),
            owned: true,
        }),
        _ => None,
    }
}

fn parse_go_return_kind(fn_node: Node<'_>, src: &str) -> Option<ReturnTypeKind> {
    let res = fn_node.child_by_field_name("result")?;
    if res.kind() != "parameter_list" {
        let ty = node_text(res, src).trim();
        let kind = parse_go_type(ty)?;
        return Some(ReturnTypeKind::GoSingle {
            is_float: matches!(kind, ParamTypeKind::Float(_)),
            is_slice_float: matches!(kind, ParamTypeKind::SliceFloat { .. }),
        });
    }
    let mut ret_types: Vec<String> = Vec::new();
    let mut cur = res.walk();
    for ch in res.named_children(&mut cur) {
        if ch.kind() != "parameter_declaration" {
            return None;
        }
        let ty_node = ch.child_by_field_name("type")?;
        let ty = node_text(ty_node, src).trim().to_string();
        let mut ncur = ch.walk();
        let names_count = ch.children_by_field_name("name", &mut ncur).count();
        for _ in 0..names_count.max(1) {
            ret_types.push(ty.clone());
        }
    }
    match ret_types.as_slice() {
        [one] => {
            let kind = parse_go_type(one)?;
            Some(ReturnTypeKind::GoSingle {
                is_float: matches!(kind, ParamTypeKind::Float(_)),
                is_slice_float: matches!(kind, ParamTypeKind::SliceFloat { .. }),
            })
        }
        [val_ty, err_ty] if err_ty == "error" => {
            let kind = parse_go_type(val_ty)?;
            Some(ReturnTypeKind::GoErrorTuple {
                is_float: matches!(kind, ParamTypeKind::Float(_)),
                is_slice_float: matches!(kind, ParamTypeKind::SliceFloat { .. }),
            })
        }
        _ => None,
    }
}

fn go_var_spec_has_call_initializer(var_spec: Node<'_>) -> bool {
    let mut stack = vec![var_spec];
    while let Some(n) = stack.pop() {
        if n.kind() == "call_expression" {
            return true;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    false
}

/// Inspects ALL `*.go` files in `pkg_dir` via Tree-sitter to reject any package containing
/// `init()`, `TestMain(...)`, `import "C"`, or side-effecting `var _ = f()` initializers, and
/// returns all package-level `var` identifiers across sibling files.
pub(super) fn go_pkg_dir_inspect_siblings(pkg_dir: &Path) -> Option<HashSet<String>> {
    let rd = fs::read_dir(pkg_dir).ok()?;
    let mut sibling_vars = HashSet::new();
    for ent in rd.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".go") {
            continue;
        }
        let txt = fs::read_to_string(ent.path()).ok()?;
        let (tree, _) = parse_core4_tree(&txt, &fname, "go")?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let mut cur = root.walk();
        for top in root.named_children(&mut cur) {
            match top.kind() {
                "function_declaration" => {
                    if let Some(nm) = top.child_by_field_name("name") {
                        let name = node_text(nm, &txt).trim();
                        if name == "init" || name == "TestMain" {
                            return None;
                        }
                    }
                }
                "import_declaration" => {
                    let mut stack = vec![top];
                    while let Some(n) = stack.pop() {
                        if n.kind() == "import_spec"
                            && let Some(pn) = n.child_by_field_name("path")
                            && unquote_simple_literal(node_text(pn, &txt)).as_deref() == Some("C")
                        {
                            return None;
                        }
                        let mut ic = n.walk();
                        for ch in n.named_children(&mut ic) {
                            stack.push(ch);
                        }
                    }
                }
                "var_declaration" => {
                    let mut stack = vec![top];
                    while let Some(n) = stack.pop() {
                        if n.kind() == "var_spec" {
                            if go_var_spec_has_call_initializer(n) {
                                return None;
                            }
                            let mut sc = n.walk();
                            for name_n in n.children_by_field_name("name", &mut sc) {
                                sibling_vars.insert(node_text(name_n, &txt).trim().to_string());
                            }
                        } else {
                            let mut vc = n.walk();
                            for ch in n.named_children(&mut vc) {
                                stack.push(ch);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some(sibling_vars)
}

/// Filters `spec_imports` down to ONLY those package aliases actually referenced inside the
/// surviving `renamed_mutants` emitted into the witness harness (`imported and not used` guard).
pub(super) fn filter_go_imports_used_in_mutants(
    spec_imports: &[GoImportSpec],
    renamed_mutants: &[(usize, String)],
) -> Vec<GoImportSpec> {
    if spec_imports.is_empty() {
        return Vec::new();
    }
    let mut used_keys: HashSet<String> = HashSet::new();
    for (_, fn_src) in renamed_mutants {
        let synthetic = format!("package p\n{}", fn_src);
        let Some((tree, _)) = parse_core4_tree(&synthetic, "m.go", "go") else {
            continue;
        };
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "selector_expression"
                && let Some(op) = n.child_by_field_name("operand")
            {
                used_keys.insert(node_text(op, &synthetic).trim().to_string());
            } else if n.kind() == "qualified_type"
                && let Some(pkg) = n.child_by_field_name("package")
            {
                used_keys.insert(node_text(pkg, &synthetic).trim().to_string());
            }
            let mut c = n.walk();
            for ch in n.children(&mut c) {
                stack.push(ch);
            }
        }
    }
    spec_imports
        .iter()
        .filter(|imp| {
            let key = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp.path.rsplit('/').next().unwrap_or(&imp.path));
            used_keys.contains(key)
        })
        .cloned()
        .collect()
}

fn go_file_header_and_imports(
    root: Node<'_>,
    src: &str,
) -> Option<(String, HashMap<String, GoImportSpec>, HashSet<String>)> {
    if src.contains("//go:build") || src.contains("// +build") {
        return None;
    }
    let mut pkg_name = None;
    let mut imports: HashMap<String, GoImportSpec> = HashMap::new();
    let mut pkg_vars: HashSet<String> = HashSet::new();

    let mut cur = root.walk();
    for top in root.named_children(&mut cur) {
        match top.kind() {
            "package_clause" => {
                let mut pc = top.walk();
                for ch in top.named_children(&mut pc) {
                    if ch.kind() == "package_identifier" {
                        let name = node_text(ch, src).trim().to_string();
                        if name.ends_with("_test") || !is_valid_ascii_ident(&name, false) {
                            return None;
                        }
                        pkg_name = Some(name);
                    }
                }
            }
            "function_declaration" => {
                if top
                    .child_by_field_name("name")
                    .is_some_and(|n| node_text(n, src).trim() == "init")
                {
                    return None;
                }
            }
            "var_declaration" => {
                // DFS so grouped `var ( a = 1; b = 2 )` inside `var_spec_list` are captured too!
                let mut stack = vec![top];
                while let Some(n) = stack.pop() {
                    if n.kind() == "var_spec" {
                        if go_var_spec_has_call_initializer(n) {
                            return None;
                        }
                        let mut sc = n.walk();
                        for name_n in n.children_by_field_name("name", &mut sc) {
                            pkg_vars.insert(node_text(name_n, src).trim().to_string());
                        }
                    } else {
                        let mut vc = n.walk();
                        for ch in n.named_children(&mut vc) {
                            stack.push(ch);
                        }
                    }
                }
            }
            "import_declaration" => {
                let mut stack = vec![top];
                while let Some(n) = stack.pop() {
                    if n.kind() == "import_spec" {
                        let path_n = n.child_by_field_name("path")?;
                        let path = unquote_simple_literal(node_text(path_n, src))?;
                        if path == "C" {
                            return None;
                        }
                        let alias = n
                            .child_by_field_name("name")
                            .map(|a| node_text(a, src).trim().to_string());
                        if matches!(alias.as_deref(), Some(".") | Some("_")) {
                            return None;
                        }
                        let key = alias
                            .clone()
                            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(&path).to_string());
                        if GO_RESERVED_HARNESS_ALIASES.contains(&key.as_str()) {
                            return None;
                        }
                        imports.insert(key, GoImportSpec { alias, path });
                    } else {
                        let mut ic = n.walk();
                        for ch in n.named_children(&mut ic) {
                            stack.push(ch);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some((pkg_name?, imports, pkg_vars))
}

fn go_check_body_purity_and_used_imports(
    fn_node: Node<'_>,
    src: &str,
    short_name: &str,
    file_imports: &HashMap<String, GoImportSpec>,
    pkg_vars: &HashSet<String>,
) -> Option<Vec<GoImportSpec>> {
    let mut used_imports: Vec<GoImportSpec> = Vec::new();
    let mut used_keys: HashSet<(Option<String>, String)> = HashSet::new();
    let body = fn_node.child_by_field_name("body")?;

    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(
            k,
            "go_statement" | "send_statement" | "select_statement" | "defer_statement" | "map_type"
        ) {
            return None;
        }
        if k == "identifier" && pkg_vars.contains(node_text(node, src).trim()) {
            return None;
        }
        if k == "qualified_type"
            && let Some(pkg) = node.child_by_field_name("package")
        {
            let pkg_key = node_text(pkg, src).trim();
            let spec = file_imports.get(pkg_key)?;
            if !GO_ALLOWED_PURE_STDLIB.contains(&spec.path.as_str()) {
                return None;
            }
            if used_keys.insert((spec.alias.clone(), spec.path.clone())) {
                used_imports.push(spec.clone());
            }
        }
        if k == "selector_expression"
            && let (Some(op), Some(field)) = (
                node.child_by_field_name("operand"),
                node.child_by_field_name("field"),
            )
            && op.kind() == "identifier"
        {
            let op_name = node_text(op, src).trim();
            let field_name = node_text(field, src).trim();
            if let Some(spec) = file_imports.get(op_name) {
                if !GO_ALLOWED_PURE_STDLIB.contains(&spec.path.as_str()) {
                    return None;
                }
                if spec.path == "fmt" && !GO_ALLOWED_FMT_FUNCS.contains(&field_name) {
                    return None;
                }
                if used_keys.insert((spec.alias.clone(), spec.path.clone())) {
                    used_imports.push(spec.clone());
                }
            }
        }
        if k == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
        {
            match func.kind() {
                "identifier" => {
                    let callee = node_text(func, src).trim();
                    if callee == short_name || !GO_ALLOWED_BUILTINS.contains(&callee) {
                        return None;
                    }
                }
                "selector_expression" => {
                    let op = func.child_by_field_name("operand")?;
                    let field = func.child_by_field_name("field")?;
                    let op_name = node_text(op, src).trim();
                    let field_name = node_text(field, src).trim();
                    let spec = file_imports.get(op_name)?;
                    if !GO_ALLOWED_PURE_STDLIB.contains(&spec.path.as_str()) {
                        return None;
                    }
                    if spec.path == "fmt" && !GO_ALLOWED_FMT_FUNCS.contains(&field_name) {
                        return None;
                    }
                    if used_keys.insert((spec.alias.clone(), spec.path.clone())) {
                        used_imports.push(spec.clone());
                    }
                }
                _ => return None,
            }
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push(ch);
        }
    }
    Some(used_imports)
}

pub(super) fn analyze_go_target_with_extra_vars(
    original_code: &str,
    rel_path: &str,
    matched_fn: &FunctionSpan,
    extra_pkg_vars: Option<&HashSet<String>>,
) -> Option<PolyglotFnSpec> {
    let short_name = matched_fn
        .name
        .split('.')
        .next_back()
        .unwrap_or(&matched_fn.name)
        .trim()
        .to_string();
    if !is_valid_ascii_ident(&short_name, false) {
        return None;
    }

    let (tree, _) = parse_core4_tree(original_code, rel_path, "go")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let (go_pkg, file_imports, mut pkg_vars) = go_file_header_and_imports(root, original_code)?;
    if let Some(extra) = extra_pkg_vars {
        pkg_vars.extend(extra.iter().cloned());
    }

    let mut best = None;
    find_fn_ast_node(root, matched_fn.start, matched_fn.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() != "function_declaration"
        || fn_node.child_by_field_name("type_parameters").is_some()
        || fn_node
            .child_by_field_name("name")
            .is_none_or(|n| node_text(n, original_code).trim() != short_name)
    {
        return None;
    }

    let params_node = fn_node.child_by_field_name("parameters")?;
    let mut params = Vec::new();
    let mut pcur = params_node.walk();
    for ch in params_node.named_children(&mut pcur) {
        if ch.kind() != "parameter_declaration" {
            return None;
        }
        let ty_node = ch.child_by_field_name("type")?;
        let kind = parse_go_type(node_text(ty_node, original_code))?;
        let mut ncur = ch.walk();
        let names: Vec<String> = ch
            .children_by_field_name("name", &mut ncur)
            .map(|n| node_text(n, original_code).trim().to_string())
            .collect();
        if names.is_empty() {
            params.push(PolyglotParam {
                name: format!("arg{}", params.len()),
                kind,
            });
        } else {
            for nm in names {
                if nm == "_" {
                    params.push(PolyglotParam {
                        name: format!("arg{}", params.len()),
                        kind: kind.clone(),
                    });
                    continue;
                }
                if !is_valid_ascii_ident(&nm, false)
                    || BANNED_PARAM_SUBSTRS
                        .iter()
                        .any(|sub| nm.to_ascii_lowercase().contains(sub))
                {
                    return None;
                }
                params.push(PolyglotParam {
                    name: nm,
                    kind: kind.clone(),
                });
            }
        }
        if params.len() > MAX_WITNESS_PARAMS {
            return None;
        }
    }

    let return_kind = parse_go_return_kind(fn_node, original_code)?;
    let go_imports = go_check_body_purity_and_used_imports(
        fn_node,
        original_code,
        &short_name,
        &file_imports,
        &pkg_vars,
    )?;
    let seeds = harvest_polyglot_seeds(fn_node, original_code, "go");

    Some(PolyglotFnSpec {
        short_name,
        params,
        return_kind,
        seeds,
        go_package: Some(go_pkg),
        go_imports,
        rust_insert_offset: 0,
    })
}

#[cfg(test)]
pub(super) fn analyze_go_target(
    original_code: &str,
    rel_path: &str,
    matched_fn: &FunctionSpan,
) -> Option<PolyglotFnSpec> {
    analyze_go_target_with_extra_vars(original_code, rel_path, matched_fn, None)
}

pub(super) fn extract_go_mutant_fn_renamed(
    mut_source: &str,
    rel_path: &str,
    short_name: &str,
    matched_fn: &FunctionSpan,
    new_name: &str,
) -> Option<String> {
    let (tree, _) = parse_core4_tree(mut_source, rel_path, "go")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut best = None;
    find_fn_ast_node(root, matched_fn.start, matched_fn.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() != "function_declaration" {
        return None;
    }
    let name_node = fn_node.child_by_field_name("name")?;
    if node_text(name_node, mut_source).trim() != short_name {
        return None;
    }
    let fn_start = fn_node.start_byte();
    let fn_end = fn_node.end_byte();
    let n_start = name_node.start_byte();
    let n_end = name_node.end_byte();
    if n_start < fn_start || n_end > fn_end || fn_end > mut_source.len() {
        return None;
    }
    let mut out = String::with_capacity(fn_end - fn_start + new_name.len());
    out.push_str(&mut_source[fn_start..n_start]);
    out.push_str(new_name);
    out.push_str(&mut_source[n_end..fn_end]);
    Some(out)
}
