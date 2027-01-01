//! Python AST purity verification & deterministic boundary seed harvester for Tier-A witnesses.

use crate::analyzers::ts_parser::{select_ts_language, with_ts_parser};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use serde::Serialize;
use std::collections::HashSet;
use tree_sitter::Node;

const MAX_HARVESTED_MAGNITUDE: i64 = 10_000;

#[derive(Debug, Default, Serialize)]
pub(super) struct WitnessSeeds {
    pub ints: Vec<i64>,
    pub floats: Vec<f64>,
    pub strs: Vec<String>,
}

const BANNED_PURE_IDENTS: &[&str] = &[
    "open",
    "Path",
    "PurePath",
    "PosixPath",
    "WindowsPath",
    "pathlib",
    "io",
    "os",
    "sys",
    "shutil",
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "sqlite3",
    "ctypes",
    "importlib",
    "__import__",
    "globals",
    "locals",
    "eval",
    "exec",
    "tempfile",
    "glob",
    "input",
    "breakpoint",
    "random",
    "time",
    "datetime",
    "uuid",
    "secrets",
];

const BANNED_PARAM_SUBSTRS: &[&str] = &[
    "path",
    "file",
    "dir",
    "url",
    "uri",
    "conn",
    "session",
    "db",
    "client",
    "request",
    "socket",
];

fn subtree_contains_banned_ident_or_yield(node: Node<'_>, src: &str, check_yield: bool) -> bool {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let k = cur.kind();
        if check_yield && matches!(k, "yield" | "await") {
            return true;
        }
        if k == "identifier" {
            let txt = node_text(cur, src);
            if BANNED_PURE_IDENTS.contains(&txt) {
                return true;
            }
        }
        let mut cursor = cur.walk();
        for ch in cur.children(&mut cursor) {
            stack.push(ch);
        }
    }
    false
}

fn is_strict_dunder_main_guard(if_node: Node<'_>, src: &str) -> bool {
    let Some(cond) = if_node.child_by_field_name("condition") else {
        return false;
    };
    let compact: String = node_text(cond, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    compact == "__name__==\"__main__\"" || compact == "__name__=='__main__'"
}

fn check_python_purity_on_tree(
    root: Node<'_>,
    original_code: &str,
    matched_fn: &FunctionSpan,
) -> bool {
    let short_name = matched_fn
        .name
        .split('.')
        .next_back()
        .unwrap_or(&matched_fn.name);

    // Check module top-level executable statements for side-effecting calls on import.
    let mut rcur = root.walk();
    for top in root.named_children(&mut rcur) {
        let tk = top.kind();
        if matches!(
            tk,
            "function_definition"
                | "class_definition"
                | "decorated_definition"
                | "import_statement"
                | "import_from_statement"
                | "comment"
        ) {
            continue;
        }
        if tk == "if_statement" && is_strict_dunder_main_guard(top, original_code) {
            continue;
        }
        if subtree_contains_banned_ident_or_yield(top, original_code, false) {
            return false;
        }
    }

    // Locate target top-level function_definition node by exact start line & name match.
    let mut target_fn: Option<Node<'_>> = None;
    let mut target_decorated: Option<Node<'_>> = None;
    let mut rcur2 = root.walk();
    for top in root.named_children(&mut rcur2) {
        let (fn_node, dec_node) = if top.kind() == "function_definition" {
            (top, None)
        } else if top.kind() == "decorated_definition" {
            let Some(def) = top.child_by_field_name("definition") else {
                continue;
            };
            if def.kind() != "function_definition" {
                continue;
            }
            (def, Some(top))
        } else {
            continue;
        };

        let s_line = dec_node
            .map(|d| d.start_position().row + 1)
            .unwrap_or(fn_node.start_position().row + 1);
        let fn_start = fn_node.start_position().row + 1;
        let e_line = fn_node.end_position().row + 1;
        let name_matches = fn_node
            .child_by_field_name("name")
            .is_some_and(|n| node_text(n, original_code) == short_name);
        if name_matches && (fn_start == matched_fn.start || s_line == matched_fn.start) && e_line >= matched_fn.end {
            target_fn = Some(fn_node);
            target_decorated = dec_node;
            break;
        }
    }

    let Some(fn_node) = target_fn else {
        return false;
    };

    // Inspect decorators for side-effecting calls
    if let Some(dec) = target_decorated {
        let mut dcur = dec.walk();
        for ch in dec.named_children(&mut dcur) {
            if ch.kind() == "decorator"
                && subtree_contains_banned_ident_or_yield(ch, original_code, true)
            {
                return false;
            }
        }
    }

    // Reject async def
    let fn_header = node_text(fn_node, original_code).trim_start();
    if fn_header.starts_with("async ") || fn_header.starts_with("async\t") {
        return false;
    }

    // Check parameters for self/cls, I/O-like names, AND default-value side effects
    if let Some(params) = fn_node.child_by_field_name("parameters") {
        if subtree_contains_banned_ident_or_yield(params, original_code, true) {
            return false;
        }
        let mut pstack = vec![params];
        let mut first_ident = true;
        while let Some(p) = pstack.pop() {
            if p.kind() == "identifier" {
                let parent_k = p.parent().map(|pp| pp.kind()).unwrap_or("");
                let is_param_name = parent_k == "parameters"
                    || (matches!(
                        parent_k,
                        "default_parameter" | "typed_parameter" | "typed_default_parameter"
                    ) && p
                        .parent()
                        .and_then(|pp| pp.child_by_field_name("name").or_else(|| pp.named_child(0)))
                        .is_some_and(|first| first.id() == p.id()));
                if is_param_name {
                    let pname = node_text(p, original_code);
                    if first_ident && matches!(pname, "self" | "cls") {
                        return false;
                    }
                    first_ident = false;
                    let lower = pname.to_ascii_lowercase();
                    if BANNED_PARAM_SUBSTRS.iter().any(|sub| lower.contains(sub)) {
                        return false;
                    }
                }
            }
            let mut pc = p.walk();
            let mut children: Vec<Node<'_>> = p.named_children(&mut pc).collect();
            children.reverse();
            for ch in children {
                pstack.push(ch);
            }
        }
    }

    // Reject yield, await, and banned I/O/OS/network/subprocess/eval/nondet identifiers in body.
    if let Some(body) = fn_node.child_by_field_name("body")
        && subtree_contains_banned_ident_or_yield(body, original_code, true)
    {
        return false;
    }

    true
}

fn harvest_python_boundary_seeds_from_tree(
    root: Node<'_>,
    original_code: &str,
    matched_fn: &FunctionSpan,
) -> WitnessSeeds {
    let mut ints: Vec<i64> = Vec::new();
    let mut seen_ints: HashSet<i64> = HashSet::new();
    let mut floats: Vec<f64> = Vec::new();
    let mut strs: Vec<String> = Vec::new();

    let mut push_int = |v: i64| {
        if v.unsigned_abs() <= MAX_HARVESTED_MAGNITUDE as u64 && seen_ints.insert(v) && ints.len() < 16 {
            ints.push(v);
        }
    };

    let mut push_float = |v: f64| {
        if v.is_finite()
            && v.abs() <= MAX_HARVESTED_MAGNITUDE as f64
            && floats.len() < 16
            && !floats.iter().any(|&f| (f - v).abs() < 1e-12)
        {
            floats.push(v);
        }
    };

    let mut push_str = |s: String| {
        if s.len() <= 32 && strs.len() < 6 && !strs.contains(&s) {
            strs.push(s);
        }
    };

    // Top-to-bottom DFS (push children in reverse) so early literals in the function come first.
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        if end_line < matched_fn.start || line > matched_fn.end {
            continue;
        }
        let kind = node.kind();
        if kind == "unary_operator" {
            let txt = node_text(node, original_code).replace(' ', "");
            if let Some(rest) = txt.strip_prefix('-') {
                if let Ok(n) = rest.replace('_', "").parse::<i64>() {
                    let neg = n.saturating_neg();
                    if neg.unsigned_abs() <= MAX_HARVESTED_MAGNITUDE as u64 {
                        push_int(neg);
                        push_int(neg.saturating_sub(1));
                        push_int(neg.saturating_add(1));
                    }
                    continue;
                } else if let Ok(f) = rest.replace('_', "").parse::<f64>() {
                    let neg = -f;
                    push_float(neg);
                    push_float(neg - 1.0);
                    push_float(neg + 1.0);
                    continue;
                }
            }
        } else if kind == "integer" {
            let raw = node_text(node, original_code).replace('_', "");
            if let Ok(n) = raw.parse::<i64>()
                && n.abs() <= MAX_HARVESTED_MAGNITUDE
            {
                push_int(n);
                push_int(n - 1);
                push_int(n + 1);
            }
        } else if kind == "float" {
            let raw = node_text(node, original_code).replace('_', "");
            if let Ok(f) = raw.parse::<f64>() {
                push_float(f);
                push_float(f - 1.0);
                push_float(f + 1.0);
            }
        } else if kind == "string"
            && node
                .parent()
                .is_some_and(|p| p.kind() == "comparison_operator")
        {
            let raw = node_text(node, original_code).trim();
            let unquoted = raw.trim_matches('"').trim_matches('\'').to_string();
            push_str(unquoted);
        }

        let mut c = node.walk();
        let mut children: Vec<Node<'_>> = node.named_children(&mut c).collect();
        children.reverse();
        for ch in children {
            stack.push(ch);
        }
    }

    for base_i in [0, 1, -1, 2] {
        push_int(base_i);
    }
    for base_f in [0.0, 1.0, -1.0, 0.5] {
        push_float(base_f);
    }
    for base_s in ["", " ", "other"] {
        push_str(base_s.to_string());
    }

    WitnessSeeds { ints, floats, strs }
}

pub(super) fn check_purity_and_harvest_seeds(
    original_code: &str,
    matched_fn: &FunctionSpan,
) -> Option<WitnessSeeds> {
    let (ts_lang, _) = select_ts_language("a.py", "python")?;
    let tree = with_ts_parser(&ts_lang, |p| p.parse(original_code, None)).flatten()?;
    let root = tree.root_node();
    if !check_python_purity_on_tree(root, original_code, matched_fn) {
        return None;
    }
    Some(harvest_python_boundary_seeds_from_tree(
        root,
        original_code,
        matched_fn,
    ))
}
