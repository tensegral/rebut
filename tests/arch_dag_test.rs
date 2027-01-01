//! Automated Architecture DAG & Cohesion Guard (`ROADMAP.md` §3.3).
//!
//! Uses `tree-sitter` + `tree-sitter-rust` (already direct crate dependencies) to enforce the
//! 4 Machine-Enforced Architecture Laws using a Progressive Layer Ratchet:
//! - Wave 1: `ENFORCED_LAYERS = &["foundation"]` + permanent `config <-> models` cycle latch.
//! - Wave 2: `ENFORCED_LAYERS = &["foundation", "engines", "interface"]` + `src/lib.rs` / `src/main.rs`
//!   caps + canonical import enforcement (no root shims inside enforced layers) + full `mod.rs` SCCs.
//! - Wave 3: `ENFORCED_LAYERS = &["foundation", "analyzers", "engines", "interface"]` + 3-tier
//!   intra-Layer-1 DAG + Core-4 crate check + 0 pre-TS maskers check.
//! - Wave 4: `analyzers::mutation` unified + Core-4 purity + Open JSON Runner Protocol v1.
//! - Wave 5: 100% of `src/` locked (4 layers, zero legacy root files, zero `lib.rs` shims,
//!   Intra-Layer-2 leaf-only DAG, non-mutation transitive guard, `<= 64,000` prod LOC ceiling).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

const ENFORCED_LAYERS: &[&str] = &["foundation", "analyzers", "engines", "interface"];
const MAX_MOD_RS_PROD_LOC: usize = 300;
const MAX_LEAF_PROD_LOC: usize = 1_000;
const MAX_LIB_RS_PROD_LOC: usize = 60;
const MAX_MAIN_RS_PROD_LOC: usize = 40;
const MAX_FN_LOC: usize = 250;
const MAX_LEAF_FAN_OUT: usize = 6;
const MAX_TOTAL_SRC_PROD_LOC: usize = 64_000;

const LAYER0_EXPECTED_FILES: &[(&str, usize)] = &[
    // Tier 0A (0 internal deps)
    ("diag", 0),
    ("text", 0),
    ("git_exec", 0),
    ("ts_lang", 0),
    // Tier 0B (imports Tier 0A only)
    ("fs_util", 1),
    ("types", 1),
    // Tier 0C (imports Tier 0A-0B only)
    ("config", 2),
    // Tier 0D (imports Tier 0A-0C only)
    ("audit", 3),
];

const LAYER1_SUBSYSTEM_TIERS: &[(&str, usize)] = &[
    // Tier 1A (0 cross-subsystem intra-Layer-1 deps; foundation::* only)
    ("git_diff", 0),
    ("test_graph", 0),
    ("ts_parser", 0),
    // Tier 1B (foundation::* + Tier 1A only)
    ("ast_index", 1),
    ("test_integrity", 1),
    // Tier 1C (foundation::* + Tier 1A + Tier 1B only)
    ("code_guard", 2),
    ("co_deletion", 2),
    ("mutation", 2),
];

/// Permanent regression latch for removed legacy root shims in `src/lib.rs`.
/// All layers MUST import canonical paths (`crate::foundation::*`, `crate::analyzers::*`,
/// `crate::engines::*`, `crate::interface::*`), never legacy root aliases.
const ROOT_SHIM_ALIASES: &[(&str, &str)] = &[
    ("config", "foundation::config"),
    ("audit", "foundation::audit"),
    ("diag", "foundation::diag"),
    ("models", "foundation::types"),
    ("ast_graph", "analyzers::ast_index"),
    ("graph_cache", "analyzers::ast_index::cache"),
    ("code_guard", "analyzers::code_guard"),
    ("git_diff", "analyzers::git_diff"),
    ("test_graph", "analyzers::test_graph"),
    ("test_integrity", "analyzers::test_integrity"),
    ("ts_parser", "analyzers::ts_parser"),
    ("mutation_gate", "analyzers::mutation"),
    ("hooks", "engines::hooks"),
    ("pr_gate", "engines::pr_gate"),
    ("rlvr_cert", "engines::rlvr_cert"),
    ("receipt", "engines::receipt"),
    ("mcp", "interface::mcp"),
];

#[derive(Debug, Clone)]
struct FnSpan {
    name: String,
    start_line: usize,
    loc: usize,
}

#[derive(Debug, Default)]
struct FileAnalysis {
    prod_loc: usize,
    internal_edges: BTreeSet<String>,
    shim_violations: Vec<(usize, String)>,
    functions: Vec<FnSpan>,
    forbidden_constructs: Vec<(usize, String)>,
    parse_errors: Vec<(usize, usize)>,
}

struct AnalyzeCtx<'a> {
    file_mod_id: &'a str,
    is_mod_rs: bool,
    enforce_canonical_imports: bool,
    known_enforced_ids: &'a BTreeSet<String>,
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

/// Splits a comma-separated predicate list strictly at parenthesis depth 0.
fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        parts.push(&s[start..]);
    }
    parts
}

/// Returns `true` ONLY if the `cfg(...)` predicate guarantees the item is excluded when
/// `test = false` (handles `cfg(test)` and nested `cfg(all(..., test, ...))` at depth 0,
/// NEVER misclassifying `cfg(all(any(unix, test, windows)))` as test-only!).
fn is_cfg_expr_test_only(expr: &str) -> bool {
    let expr = expr.trim();
    if expr == "test" {
        return true;
    }
    if let Some(inner) = expr.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) {
        return split_top_level_commas(inner)
            .into_iter()
            .any(is_cfg_expr_test_only);
    }
    if let Some(inner) = expr.strip_prefix("any(").and_then(|s| s.strip_suffix(')')) {
        let items = split_top_level_commas(inner);
        return !items.is_empty() && items.into_iter().all(is_cfg_expr_test_only);
    }
    false
}

fn is_cfg_test_attr(attr_text: &str) -> bool {
    let compact: String = attr_text.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    let Some(cfg_args) = inner.strip_prefix("cfg(").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    is_cfg_expr_test_only(cfg_args)
}

/// Detects both direct `#[path = "..."]` and conditional `#[cfg_attr(..., path = "...")]`.
fn is_path_attr(attr_text: &str) -> bool {
    let compact: String = attr_text.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    if inner.starts_with("path=") {
        return true;
    }
    if let Some(args) = inner
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return split_top_level_commas(args)
            .into_iter()
            .skip(1)
            .any(|attr| attr.starts_with("path=") || attr.contains(",path="));
    }
    false
}

fn resolve_segments_to_target(
    raw_segments: &[String],
    current_module_path: &[String],
    ctx: &AnalyzeCtx<'_>,
    in_use_decl: bool,
    line_1based: usize,
    analysis: &mut FileAnalysis,
) -> Option<String> {
    if raw_segments.is_empty() {
        return None;
    }
    let first = raw_segments[0].as_str();
    let mut base: Vec<String>;
    let mut idx: usize;

    if matches!(first, "crate" | "super" | "self" | "$crate") {
        base = if first == "crate" || first == "$crate" {
            Vec::new()
        } else {
            current_module_path.to_vec()
        };
        idx = if matches!(first, "crate" | "$crate" | "self") {
            1
        } else {
            0
        };
    } else if ctx.is_mod_rs {
        // Inside `mod.rs`, resolve relative child module paths like `pub use policy::HookOutcome;`
        // or `verify_cmds::cmd_verify(...)` against `known_enforced_ids`.
        let child_candidate = if current_module_path.is_empty() {
            first.to_string()
        } else {
            format!("{}::{}", current_module_path.join("::"), first)
        };
        if ctx.known_enforced_ids.contains(&child_candidate) {
            base = current_module_path.to_vec();
            idx = 0;
        } else {
            return None;
        }
    } else {
        return None;
    }

    while idx < raw_segments.len() {
        match raw_segments[idx].as_str() {
            "super" => {
                if base.is_empty() {
                    return Some("<super_above_crate_root>".to_string());
                }
                base.pop();
                idx += 1;
            }
            "self" => {
                idx += 1;
            }
            seg => {
                base.push(seg.to_string());
                idx += 1;
            }
        }
    }

    if base.is_empty() {
        return if in_use_decl {
            // Fail closed on `use crate as root;`, `use crate::*;`, `use super::*;` at crate root
            Some("<crate_root_alias_or_glob>".to_string())
        } else {
            None
        };
    }

    // Canonicalize temporary root shims and ban their use inside enforced layers.
    if let Some(&(_, canonical)) = ROOT_SHIM_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == base[0].as_str())
    {
        if ctx.enforce_canonical_imports {
            analysis.shim_violations.push((
                line_1based,
                format!(
                    "uses root shim `{}` instead of canonical `crate::{}`",
                    base[0], canonical
                ),
            ));
        }
        let mut expanded: Vec<String> = canonical.split("::").map(ToString::to_string).collect();
        expanded.extend(base.into_iter().skip(1));
        base = expanded;
    }

    let target = if ENFORCED_LAYERS.contains(&base[0].as_str()) {
        let mut matched: Option<String> = None;
        for len in (1..=base.len()).rev() {
            let cand = base[..len].join("::");
            if ctx.known_enforced_ids.contains(&cand) {
                matched = Some(cand);
                break;
            }
        }
        matched.unwrap_or_else(|| base[..base.len().min(2)].join("::"))
    } else {
        base[0].clone()
    };

    // Suppress references resolving strictly to the enclosing file module (including from inline `mod inner {}`).
    if target == ctx.file_mod_id {
        return None;
    }
    Some(target)
}

fn expand_use_tree(
    node: Node<'_>,
    src: &str,
    prefix: &[String],
    out: &mut Vec<Vec<String>>,
) {
    match node.kind() {
        "identifier" | "crate" | "super" | "self" | "metavariable" => {
            let mut path = prefix.to_vec();
            path.push(node_text(node, src).trim().to_string());
            out.push(path);
        }
        "scoped_identifier" => {
            let mut segs = Vec::new();
            collect_scoped_segments(node, src, &mut segs);
            let mut path = prefix.to_vec();
            path.extend(segs);
            out.push(path);
        }
        "use_as_clause" => {
            if let Some(p) = node.child_by_field_name("path") {
                expand_use_tree(p, src, prefix, out);
            }
        }
        "use_wildcard" => {
            if let Some(p) = node.named_child(0) {
                expand_use_tree(p, src, prefix, out);
            } else if !prefix.is_empty() {
                out.push(prefix.to_vec());
            }
        }
        "scoped_use_list" => {
            let mut next_prefix = prefix.to_vec();
            if let Some(p) = node.child_by_field_name("path") {
                let mut segs = Vec::new();
                collect_scoped_segments(p, src, &mut segs);
                next_prefix.extend(segs);
            }
            if let Some(list) = node.child_by_field_name("list") {
                expand_use_tree(list, src, &next_prefix, out);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                expand_use_tree(child, src, prefix, out);
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                expand_use_tree(child, src, prefix, out);
            }
        }
    }
}

fn collect_scoped_segments(node: Node<'_>, src: &str, out: &mut Vec<String>) {
    match node.kind() {
        "scoped_identifier" | "scoped_type_identifier" => {
            if let Some(p) = node.child_by_field_name("path") {
                collect_scoped_segments(p, src, out);
            }
            if let Some(name) = node.child_by_field_name("name") {
                let t = node_text(name, src).trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
        "identifier" | "type_identifier" | "crate" | "super" | "self" => {
            let t = node_text(node, src).trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
        _ => {}
    }
}

/// Scans flat lexical tokens inside macro `token_tree` nodes (ignoring string/raw-string/char/comment
/// nodes) for `("crate" | "super" | "$crate") ("::" ident)+` runs so macro arguments like
/// `vec![crate::ast_graph::X]` or `thread_local! { ... }` cannot silently bypass the DAG guard.
fn scan_token_tree(
    node: Node<'_>,
    src: &str,
    current_module_path: &[String],
    ctx: &AnalyzeCtx<'_>,
    analysis: &mut FileAnalysis,
) {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
    let mut i = 0usize;
    while i < children.len() {
        let ch = children[i];
        let kind = ch.kind();
        if matches!(
            kind,
            "string_literal" | "raw_string_literal" | "char_literal" | "line_comment" | "block_comment"
        ) {
            i += 1;
            continue;
        }
        if kind == "token_tree" {
            scan_token_tree(ch, src, current_module_path, ctx, analysis);
            i += 1;
            continue;
        }
        let tok = node_text(ch, src).trim();
        let line_1based = ch.start_position().row + 1;
        if matches!(tok, "crate" | "super" | "$crate") {
            let mut segs = vec![tok.to_string()];
            let mut j = i + 1;
            while j + 1 < children.len() && node_text(children[j], src).trim() == "::" {
                let next_node = children[j + 1];
                let next_tok = node_text(next_node, src).trim();
                if next_node.kind() == "token_tree" && next_tok.starts_with('{') {
                    let mut inner_cur = next_node.walk();
                    for inner_ch in next_node.children(&mut inner_cur) {
                        if matches!(inner_ch.kind(), "identifier" | "super" | "self") {
                            let mut branch = segs.clone();
                            branch.push(node_text(inner_ch, src).trim().to_string());
                            if let Some(tgt) = resolve_segments_to_target(
                                &branch,
                                current_module_path,
                                ctx,
                                true,
                                line_1based,
                                analysis,
                            ) {
                                analysis.internal_edges.insert(tgt);
                            }
                        }
                    }
                    j += 2;
                    break;
                }
                if next_tok == "*" {
                    if let Some(tgt) = resolve_segments_to_target(
                        &segs,
                        current_module_path,
                        ctx,
                        true,
                        line_1based,
                        analysis,
                    ) {
                        analysis.internal_edges.insert(tgt);
                    }
                    j += 2;
                    break;
                }
                if !next_tok.is_empty()
                    && next_tok
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    segs.push(next_tok.to_string());
                    j += 2;
                } else {
                    break;
                }
            }
            if segs.len() >= 2 {
                if let Some(tgt) = resolve_segments_to_target(
                    &segs,
                    current_module_path,
                    ctx,
                    false,
                    line_1based,
                    analysis,
                ) {
                    analysis.internal_edges.insert(tgt);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

/// Inspects non-`#[cfg(test)]` attributes for proc-macro paths (`#[crate::foo::attr]`),
/// `#[serde(default = "crate::...")]` path-string callbacks, and `token_tree` references.
fn scan_attribute_for_deps(
    attr_node: Node<'_>,
    src: &str,
    current_module_path: &[String],
    ctx: &AnalyzeCtx<'_>,
    analysis: &mut FileAnalysis,
) {
    let mut stack = vec![attr_node];
    while let Some(cur) = stack.pop() {
        let line_1based = cur.start_position().row + 1;
        match cur.kind() {
            "scoped_identifier" | "scoped_type_identifier" => {
                let mut segs = Vec::new();
                collect_scoped_segments(cur, src, &mut segs);
                if let Some(tgt) = resolve_segments_to_target(
                    &segs,
                    current_module_path,
                    ctx,
                    false,
                    line_1based,
                    analysis,
                ) {
                    analysis.internal_edges.insert(tgt);
                }
            }
            "token_tree" => {
                scan_token_tree(cur, src, current_module_path, ctx, analysis);
                let mut c = cur.walk();
                for ch in cur.children(&mut c) {
                    if ch.kind() == "string_literal" {
                        let unquoted = node_text(ch, src).trim().trim_matches('"');
                        if unquoted.starts_with("crate::") || unquoted.starts_with("super::") {
                            let segs: Vec<String> =
                                unquoted.split("::").map(ToString::to_string).collect();
                            if let Some(tgt) = resolve_segments_to_target(
                                &segs,
                                current_module_path,
                                ctx,
                                false,
                                ch.start_position().row + 1,
                                analysis,
                            ) {
                                analysis.internal_edges.insert(tgt);
                            }
                        }
                    } else if ch.kind() == "token_tree" {
                        stack.push(ch);
                    }
                }
            }
            _ => {
                let mut c = cur.walk();
                for ch in cur.named_children(&mut c) {
                    stack.push(ch);
                }
            }
        }
    }
}

fn collect_parse_errors(node: Node<'_>, out: &mut Vec<(usize, usize)>) {
    if node.is_error() || node.is_missing() {
        let pos = node.start_position();
        out.push((pos.row + 1, pos.column + 1));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_error() || child.is_missing() {
            collect_parse_errors(child, out);
        }
    }
}

fn walk_container(
    container: Node<'_>,
    src: &str,
    current_module_path: &[String],
    ctx: &AnalyzeCtx<'_>,
    test_lines: &mut BTreeSet<usize>,
    analysis: &mut FileAnalysis,
) {
    let mut cursor = container.walk();
    let children: Vec<Node<'_>> = container.named_children(&mut cursor).collect();
    let mut pending_attrs: Vec<Node<'_>> = Vec::new();

    for child in children {
        let kind = child.kind();
        if kind == "line_comment" || kind == "block_comment" {
            continue;
        }
        if kind == "attribute_item" {
            let txt = node_text(child, src);
            if is_path_attr(txt) {
                analysis.forbidden_constructs.push((
                    child.start_position().row + 1,
                    format!("forbidden path attribute `{}`", txt.trim()),
                ));
            }
            pending_attrs.push(child);
            continue;
        }
        if kind == "inner_attribute_item" {
            let txt = node_text(child, src);
            if is_path_attr(txt) {
                analysis.forbidden_constructs.push((
                    child.start_position().row + 1,
                    format!("forbidden inner path attribute `{}`", txt.trim()),
                ));
            }
            scan_attribute_for_deps(child, src, current_module_path, ctx, analysis);
            continue;
        }

        let is_cfg_test = pending_attrs
            .iter()
            .any(|a| is_cfg_test_attr(node_text(*a, src)));
        if is_cfg_test {
            for attr in &pending_attrs {
                for r in attr.start_position().row..=attr.end_position().row {
                    test_lines.insert(r);
                }
            }
            for r in child.start_position().row..=child.end_position().row {
                test_lines.insert(r);
            }
            pending_attrs.clear();
            continue;
        }
        for attr in pending_attrs.drain(..) {
            scan_attribute_for_deps(attr, src, current_module_path, ctx, analysis);
        }

        visit_prod_node(child, src, current_module_path, ctx, test_lines, analysis);
    }
}

fn visit_prod_node(
    node: Node<'_>,
    src: &str,
    current_module_path: &[String],
    ctx: &AnalyzeCtx<'_>,
    test_lines: &mut BTreeSet<usize>,
    analysis: &mut FileAnalysis,
) {
    let line_1based = node.start_position().row + 1;
    match node.kind() {
        "source_file" | "declaration_list" | "block" => {
            walk_container(node, src, current_module_path, ctx, test_lines, analysis);
            return;
        }
        "extern_crate_declaration" => {
            analysis.forbidden_constructs.push((
                line_1based,
                format!("forbidden `{}`", node_text(node, src).trim()),
            ));
            return;
        }
        "mod_item" => {
            let mod_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .unwrap_or_default();
            if let Some(body) = node.child_by_field_name("body") {
                // Inline submodule (`mod inner { ... }`) pushes its name so `super::` resolves cleanly.
                let mut child_path = current_module_path.to_vec();
                if !mod_name.is_empty() {
                    child_path.push(mod_name);
                }
                let inner_ctx = AnalyzeCtx {
                    file_mod_id: ctx.file_mod_id,
                    is_mod_rs: false,
                    enforce_canonical_imports: ctx.enforce_canonical_imports,
                    known_enforced_ids: ctx.known_enforced_ids,
                };
                walk_container(body, src, &child_path, &inner_ctx, test_lines, analysis);
            } else if !ctx.is_mod_rs {
                // External `mod foo;` inside a leaf file (outside mod.rs) is forbidden fail-closed.
                analysis.forbidden_constructs.push((
                    line_1based,
                    format!("external `mod {};` inside leaf file", mod_name),
                ));
            } else if !mod_name.is_empty() {
                // Record structural `mod.rs -> child` edge so any reverse `leaf -> mod.rs` import
                // forms an explicit cycle in Tarjan SCC.
                let child_id = if current_module_path.is_empty() {
                    mod_name
                } else {
                    format!("{}::{}", current_module_path.join("::"), mod_name)
                };
                if ctx.known_enforced_ids.contains(&child_id) && child_id != ctx.file_mod_id {
                    analysis.internal_edges.insert(child_id);
                }
            }
            return;
        }
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                let mut paths = Vec::new();
                expand_use_tree(arg, src, &[], &mut paths);
                for segs in paths {
                    if let Some(tgt) = resolve_segments_to_target(
                        &segs,
                        current_module_path,
                        ctx,
                        true,
                        line_1based,
                        analysis,
                    ) {
                        analysis.internal_edges.insert(tgt);
                    }
                }
            }
            return;
        }
        "function_item" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_else(|| "<anon>".to_string());
            let start_row = node.start_position().row;
            let end_row = node.end_position().row;
            analysis.functions.push(FnSpan {
                name,
                start_line: start_row + 1,
                loc: end_row.saturating_sub(start_row) + 1,
            });
        }
        "scoped_identifier" | "scoped_type_identifier" => {
            let parent_is_scoped = node
                .parent()
                .is_some_and(|p| matches!(p.kind(), "scoped_identifier" | "scoped_type_identifier"));
            if !parent_is_scoped {
                let mut segs = Vec::new();
                collect_scoped_segments(node, src, &mut segs);
                if let Some(tgt) = resolve_segments_to_target(
                    &segs,
                    current_module_path,
                    ctx,
                    false,
                    line_1based,
                    analysis,
                ) {
                    analysis.internal_edges.insert(tgt);
                }
            }
        }
        "macro_invocation" => {
            if let Some(mac) = node.child_by_field_name("macro") {
                let mac_txt = node_text(mac, src).trim();
                let mac_norm = mac_txt.strip_prefix("::").unwrap_or(mac_txt);
                if matches!(mac_norm, "include" | "std::include" | "core::include") {
                    analysis.forbidden_constructs.push((
                        line_1based,
                        format!("forbidden `{}!(...)`", mac_txt),
                    ));
                }
                let mut segs = Vec::new();
                collect_scoped_segments(mac, src, &mut segs);
                if let Some(tgt) = resolve_segments_to_target(
                    &segs,
                    current_module_path,
                    ctx,
                    false,
                    line_1based,
                    analysis,
                ) {
                    analysis.internal_edges.insert(tgt);
                }
            }
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "token_tree" {
                    scan_token_tree(ch, src, current_module_path, ctx, analysis);
                }
            }
            return;
        }
        "macro_definition" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                scan_token_tree(ch, src, current_module_path, ctx, analysis);
            }
            return;
        }
        "attribute_item" | "inner_attribute_item" => {
            let txt = node_text(node, src);
            if is_path_attr(txt) {
                analysis.forbidden_constructs.push((
                    line_1based,
                    format!("forbidden path attribute `{}`", txt.trim()),
                ));
            }
            scan_attribute_for_deps(node, src, current_module_path, ctx, analysis);
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit_prod_node(child, src, current_module_path, ctx, test_lines, analysis);
    }
}

fn analyze_rust_source(
    src: &str,
    current_module_path: &[String],
    is_mod_rs: bool,
    enforce_canonical_imports: bool,
    known_enforced_ids: &BTreeSet<String>,
) -> FileAnalysis {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("tree-sitter-rust grammar");
    let tree = parser.parse(src, None).expect("parse rust file");
    let mut test_lines = BTreeSet::new();
    let mut analysis = FileAnalysis::default();

    if tree.root_node().has_error() {
        collect_parse_errors(tree.root_node(), &mut analysis.parse_errors);
    }

    let file_mod_id = current_module_path.join("::");
    let ctx = AnalyzeCtx {
        file_mod_id: &file_mod_id,
        is_mod_rs,
        enforce_canonical_imports,
        known_enforced_ids,
    };

    walk_container(
        tree.root_node(),
        src,
        current_module_path,
        &ctx,
        &mut test_lines,
        &mut analysis,
    );

    let total_lines = src.lines().count();
    analysis.prod_loc = total_lines.saturating_sub(test_lines.len());
    analysis
}

fn repo_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

type EnforcedFileEntry = (PathBuf, Vec<String>, bool);

fn collect_layer_files(layer: &str) -> Vec<EnforcedFileEntry> {
    let layer_dir = repo_src_dir().join(layer);
    let mut out = Vec::new();
    for entry_res in walkdir::WalkDir::new(&layer_dir)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry_res.expect("WalkDir error in enforced layer (fail-closed)");
        assert!(
            !entry.file_type().is_symlink(),
            "Symlink forbidden inside enforced layer: {}",
            entry.path().display()
        );
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let rel = path.strip_prefix(repo_src_dir()).expect("strip src");
        let is_mod_rs = path.file_name().and_then(|s| s.to_str()) == Some("mod.rs");
        let mut mod_path: Vec<String> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str().map(ToString::to_string))
            .collect();
        if let Some(last) = mod_path.last_mut() {
            if is_mod_rs {
                mod_path.pop();
            } else if let Some(stem) = last.strip_suffix(".rs") {
                *last = stem.to_string();
            }
        }
        out.push((path.to_path_buf(), mod_path, is_mod_rs));
    }
    out
}

fn collect_all_enforced_files() -> (Vec<EnforcedFileEntry>, BTreeSet<String>) {
    let mut all = Vec::new();
    let mut ids = BTreeSet::new();
    for &layer in ENFORCED_LAYERS {
        let files = collect_layer_files(layer);
        for (p, mp, is_mod) in files {
            ids.insert(mp.join("::"));
            all.push((p, mp, is_mod));
        }
    }
    (all, ids)
}

fn tarjan_scc(graph: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    struct State<'a> {
        graph: &'a BTreeMap<String, BTreeSet<String>>,
        index: usize,
        indices: HashMap<String, usize>,
        lowlink: HashMap<String, usize>,
        stack: Vec<String>,
        on_stack: BTreeSet<String>,
        sccs: Vec<Vec<String>>,
    }

    fn strongconnect(v: &str, st: &mut State<'_>) {
        st.indices.insert(v.to_string(), st.index);
        st.lowlink.insert(v.to_string(), st.index);
        st.index += 1;
        st.stack.push(v.to_string());
        st.on_stack.insert(v.to_string());

        if let Some(neighbors) = st.graph.get(v) {
            for w in neighbors {
                if !st.graph.contains_key(w) {
                    continue;
                }
                if !st.indices.contains_key(w) {
                    strongconnect(w, st);
                    let lw = st.lowlink[w];
                    let lv = st.lowlink.get_mut(v).unwrap();
                    *lv = (*lv).min(lw);
                } else if st.on_stack.contains(w) {
                    let iw = st.indices[w];
                    let lv = st.lowlink.get_mut(v).unwrap();
                    *lv = (*lv).min(iw);
                }
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                let done = w == v;
                scc.push(w);
                if done {
                    break;
                }
            }
            st.sccs.push(scc);
        }
    }

    let mut st = State {
        graph,
        index: 0,
        indices: HashMap::new(),
        lowlink: HashMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };

    for node in graph.keys() {
        if !st.indices.contains_key(node) {
            strongconnect(node, &mut st);
        }
    }
    st.sccs
}

#[test]
fn test_wave3_ratchet_layers_active() {
    assert_eq!(
        ENFORCED_LAYERS,
        &["foundation", "analyzers", "engines", "interface"]
    );
}

#[test]
fn test_wave3_intra_layer1_dag() {
    let (_, known_ids) = collect_all_enforced_files();
    let ranks: HashMap<&str, usize> = LAYER1_SUBSYSTEM_TIERS.iter().copied().collect();
    let files = collect_layer_files("analyzers");
    assert!(
        !files.is_empty(),
        "Expected Layer 1 files under src/analyzers/"
    );

    let mut violations = Vec::new();
    let mut seen_subsystems = BTreeSet::new();

    for (path, mod_path, is_mod_rs) in &files {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");

        let src = fs::read_to_string(path).expect("read analyzer file");
        let analysis = analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids);

        for (line, col) in &analysis.parse_errors {
            violations.push(format!(
                "{}:{}:{}: tree-sitter-rust parse ERROR (fail-closed)",
                rel, line, col
            ));
        }
        for (line, desc) in &analysis.forbidden_constructs {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }
        for (line, desc) in &analysis.shim_violations {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }

        if *is_mod_rs && mod_path.as_slice() == ["analyzers"] {
            for edge in &analysis.internal_edges {
                if !edge.starts_with("analyzers::") {
                    violations.push(format!(
                        "{}: analyzers/mod.rs must only declare/export analyzers::* children, found `{}`",
                        rel, edge
                    ));
                }
            }
            continue;
        }

        let Some(src_subsys) = mod_path.get(1).map(String::as_str) else {
            violations.push(format!(
                "{}: unexpected module path {:?} under src/analyzers/ (fail-closed)",
                rel, mod_path
            ));
            continue;
        };
        let Some(&src_rank) = ranks.get(src_subsys) else {
            violations.push(format!(
                "{}: unregistered subsystem `{}` under src/analyzers/ (fail-closed)",
                rel, src_subsys
            ));
            continue;
        };
        seen_subsystems.insert(src_subsys.to_string());

        for edge in &analysis.internal_edges {
            if edge.starts_with("foundation::") {
                continue;
            }
            let Some(rest) = edge.strip_prefix("analyzers::") else {
                violations.push(format!(
                    "{}: Layer 1 (`analyzers`) forbidden import `{}` (only `foundation::*` and lower-tier `analyzers::*` allowed)",
                    rel, edge
                ));
                continue;
            };
            let dst_subsys = rest.split("::").next().unwrap_or("");
            if dst_subsys == src_subsys {
                // Intra-subsystem edges allowed (cycles + leaf->mod.rs enforced globally).
                continue;
            }
            let Some(&dst_rank) = ranks.get(dst_subsys) else {
                violations.push(format!(
                    "{}: edge to unregistered analyzer subsystem `{}`",
                    rel, edge
                ));
                continue;
            };
            if dst_rank >= src_rank {
                violations.push(format!(
                    "{}: analyzers::{} (tier 1{}) -> analyzers::{} (tier 1{}): violates strict rank(dst) < rank(src)",
                    rel,
                    src_subsys,
                    ['A', 'B', 'C'][src_rank],
                    dst_subsys,
                    ['A', 'B', 'C'][dst_rank]
                ));
            }
        }
    }

    for &(exp, _) in LAYER1_SUBSYSTEM_TIERS {
        if !seen_subsystems.contains(exp) {
            violations.push(format!(
                "Missing expected Layer 1 subsystem `src/analyzers/{}`",
                exp
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Wave 3 Intra-Layer-1 DAG violations:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave3_zero_pre_ts_maskers_and_core4_crates() {
    let repo_root = repo_src_dir()
        .parent()
        .expect("repo root")
        .to_path_buf();

    let forbidden_crates = [
        "tree-sitter-c",
        "tree-sitter-c-sharp",
        "tree-sitter-cpp",
        "tree-sitter-java",
    ];
    let mut violations = Vec::new();

    let cargo_toml = fs::read_to_string(repo_root.join("Cargo.toml")).expect("read Cargo.toml");
    for (idx, line) in cargo_toml.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let lhs = trimmed.split('=').next().unwrap_or("").trim().trim_matches('"');
        for &c in &forbidden_crates {
            if lhs == c || trimmed.contains(&format!("\"{}\"", c)) {
                violations.push(format!(
                    "Cargo.toml:{}: forbidden Tier-2 crate `{}` still present",
                    idx + 1,
                    c
                ));
            }
        }
    }

    let cargo_lock = fs::read_to_string(repo_root.join("Cargo.lock")).expect("read Cargo.lock");
    for (idx, line) in cargo_lock.lines().enumerate() {
        let trimmed = line.trim();
        for &c in &forbidden_crates {
            if trimmed == format!("name = \"{}\"", c)
                || trimmed.contains(&format!("\"{}\"", c))
                || trimmed.contains(&format!("\"{} ", c))
            {
                violations.push(format!(
                    "Cargo.lock:{}: forbidden Tier-2 crate `{}` still locked",
                    idx + 1,
                    c
                ));
            }
        }
    }

    let forbidden_maskers: BTreeSet<&str> = [
        "mask_python_line",
        "mask_brace_line",
        "mask_line_with_block_comment",
        "non_quote_apostrophe_len",
        "scan_python_signature_colon",
        "update_triple_quote_state",
        "mask_python_comments_keep_strings",
        "mask_brace_comments_keep_strings",
    ]
    .into_iter()
    .collect();

    fn walk_fn_defs(
        node: Node<'_>,
        src: &str,
        rel: &str,
        forbidden: &BTreeSet<&str>,
        out: &mut Vec<String>,
    ) {
        if node.kind() == "function_item"
            && let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).trim();
                if forbidden.contains(name) {
                    out.push(format!(
                        "{}:{}: forbidden pre-TS masker function `{}` still defined",
                        rel,
                        node.start_position().row + 1,
                        name
                    ));
                }
            }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_fn_defs(child, src, rel, forbidden, out);
        }
    }

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("load rust grammar");

    for entry_res in walkdir::WalkDir::new(repo_src_dir())
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry_res.expect("WalkDir src/");
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = fs::read_to_string(path).expect("read src file");
        let tree = parser.parse(&src, None).expect("parse src file");
        walk_fn_defs(tree.root_node(), &src, &rel, &forbidden_maskers, &mut violations);
    }

    assert!(
        violations.is_empty(),
        "Wave 3 Core-4 / zero-pre-TS-masker violations:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave1_layer0_purity() {
    let (_, known_ids) = collect_all_enforced_files();
    let expected_leaves: BTreeSet<&str> = LAYER0_EXPECTED_FILES.iter().map(|(n, _)| *n).collect();
    let files = collect_layer_files("foundation");
    assert!(
        !files.is_empty(),
        "Expected Layer 0 files under src/foundation/"
    );

    let mut violations = Vec::new();
    let mut seen_leaves = BTreeSet::new();

    for (path, mod_path, is_mod_rs) in &files {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if *is_mod_rs {
            if mod_path.as_slice() != ["foundation"] {
                violations.push(format!(
                    "{}: unexpected nested mod.rs under src/foundation/ (fail-closed)",
                    rel
                ));
            }
        } else if mod_path.len() != 2 || !expected_leaves.contains(mod_path[1].as_str()) {
            violations.push(format!(
                "{}: unregistered file or subdirectory under src/foundation/ (fail-closed)",
                rel
            ));
        } else {
            seen_leaves.insert(mod_path[1].clone());
        }

        let src = fs::read_to_string(path).expect("read foundation file");
        let analysis = analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids);

        for (line, col) in &analysis.parse_errors {
            violations.push(format!(
                "{}:{}:{}: tree-sitter-rust parse ERROR (fail-closed)",
                rel, line, col
            ));
        }
        for (line, desc) in &analysis.forbidden_constructs {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }
        for (line, desc) in &analysis.shim_violations {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }
        for edge in &analysis.internal_edges {
            if !edge.starts_with("foundation::") {
                violations.push(format!(
                    "{}: Layer 0 purity violation -> imports `{}` outside `foundation::*`",
                    rel, edge
                ));
            }
        }
    }

    for &exp in &expected_leaves {
        if !seen_leaves.contains(exp) {
            violations.push(format!(
                "Missing expected Layer 0 module src/foundation/{}.rs",
                exp
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Layer 0 purity violations:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave1_intra_layer0_dag() {
    let (_, known_ids) = collect_all_enforced_files();
    let ranks: HashMap<&str, usize> = LAYER0_EXPECTED_FILES.iter().copied().collect();
    let files = collect_layer_files("foundation");
    let mut violations = Vec::new();

    for (path, mod_path, is_mod_rs) in &files {
        if *is_mod_rs {
            continue;
        }
        let src_leaf = mod_path[1].as_str();
        let src_rank = *ranks.get(src_leaf).expect("registered leaf");
        let src = fs::read_to_string(path).expect("read file");
        let analysis = analyze_rust_source(&src, mod_path, false, true, &known_ids);

        for edge in &analysis.internal_edges {
            let Some(dst_leaf) = edge.strip_prefix("foundation::") else {
                violations.push(format!(
                    "foundation::{}: non-foundation edge {}",
                    src_leaf, edge
                ));
                continue;
            };
            let Some(&dst_rank) = ranks.get(dst_leaf) else {
                violations.push(format!(
                    "foundation::{}: edge to unregistered target {}",
                    src_leaf, edge
                ));
                continue;
            };
            if dst_rank >= src_rank {
                violations.push(format!(
                    "foundation::{} (tier {}) -> foundation::{} (tier {}): violates strict rank(dst) < rank(src)",
                    src_leaf, src_rank, dst_leaf, dst_rank
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Intra-Layer-0 DAG violations:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave2_enforced_layers_zero_cycles_and_boundaries() {
    let (files, known_ids) = collect_all_enforced_files();
    assert!(!files.is_empty(), "Expected enforced layer files");

    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut violations = Vec::new();

    for (path, mod_path, is_mod_rs) in &files {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let id = mod_path.join("::");
        let src = fs::read_to_string(path).expect("read enforced file");
        let analysis = analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids);

        for (line, col) in &analysis.parse_errors {
            violations.push(format!(
                "{}:{}:{}: tree-sitter-rust parse ERROR (fail-closed)",
                rel, line, col
            ));
        }
        for (line, desc) in &analysis.forbidden_constructs {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }
        for (line, desc) in &analysis.shim_violations {
            violations.push(format!("{}:{}: {}", rel, line, desc));
        }

        // Leaf files MUST NEVER import their own enclosing mod.rs (prevents `mod.rs <-> leaf` cycles).
        if !*is_mod_rs && mod_path.len() >= 2 {
            let parent_mod = mod_path[..mod_path.len() - 1].join("::");
            if analysis.internal_edges.contains(&parent_mod) {
                violations.push(format!(
                    "{}: leaf imports enclosing mod.rs `{}` (extract shared items into a leaf module)",
                    rel, parent_mod
                ));
            }
        }

        // Layer 2 (`engines`) boundaries
        if mod_path.first().map(String::as_str) == Some("engines") {
            for edge in &analysis.internal_edges {
                if edge == "interface" || edge.starts_with("interface::") {
                    violations.push(format!(
                        "{}: Layer 2 (`engines`) must never import Layer 3 (`{}`)",
                        rel, edge
                    ));
                }
            }
            if id == "engines::blind" {
                for edge in &analysis.internal_edges {
                    if edge.starts_with("engines::")
                        || edge == "analyzers::mutation"
                        || edge.starts_with("analyzers::mutation::")
                        || matches!(
                            edge.as_str(),
                            "engines" | "pr_gate" | "rlvr_cert" | "receipt" | "mutation_gate"
                        )
                    {
                        violations.push(format!(
                            "{}: `engines::blind` must not import sibling engine or L2 peer `{}`",
                            rel, edge
                        ));
                    }
                }
            }
            if id == "engines::hooks" || id.starts_with("engines::hooks::") {
                for edge in &analysis.internal_edges {
                    if id == "engines::hooks::file_guard"
                        && edge == "engines::pr_gate::runner_config"
                    {
                        continue;
                    }
                    if (edge.starts_with("engines::") && !edge.starts_with("engines::hooks::"))
                        || edge == "analyzers::mutation"
                        || edge.starts_with("analyzers::mutation::")
                        || matches!(
                            edge.as_str(),
                            "engines" | "rlvr_cert" | "receipt" | "mutation_gate"
                        )
                    {
                        violations.push(format!(
                            "{}: `engines::hooks` leaf must not import forbidden Layer 2 peer `{}`",
                            rel, edge
                        ));
                    }
                }
            }
        }

        // Layer 3 (`interface`) boundaries: MCP must never import CLI
        if id == "interface::mcp" || id.starts_with("interface::mcp::") {
            for edge in &analysis.internal_edges {
                if edge == "interface::cli" || edge.starts_with("interface::cli::") {
                    violations.push(format!(
                        "{}: `interface::mcp` must never import `interface::cli` (`{}`)",
                        rel, edge
                    ));
                }
            }
        }

        if analysis.internal_edges.contains(&id) {
            violations.push(format!("{}: self-edge `{}` detected", rel, id));
        }

        graph.insert(id, analysis.internal_edges);
    }

    let cycles: Vec<Vec<String>> = tarjan_scc(&graph)
        .into_iter()
        .filter(|scc| scc.len() > 1)
        .collect();
    if !cycles.is_empty() {
        violations.push(format!(
            "Tarjan SCC cycles detected across enforced layers (including mod.rs): {:?}",
            cycles
        ));
    }

    assert!(
        violations.is_empty(),
        "Enforced layer boundary / cycle violations:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave2_enforced_layers_size_and_cohesion_caps() {
    let (files, known_ids) = collect_all_enforced_files();
    let mut violations = Vec::new();

    for (path, mod_path, is_mod_rs) in &files {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = fs::read_to_string(path).expect("read enforced file");
        let analysis = analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids);

        let cap = if *is_mod_rs {
            MAX_MOD_RS_PROD_LOC
        } else {
            MAX_LEAF_PROD_LOC
        };
        if analysis.prod_loc > cap {
            violations.push(format!(
                "{}: prod LOC {} exceeds cap {}",
                rel, analysis.prod_loc, cap
            ));
        }

        if !*is_mod_rs && analysis.internal_edges.len() > MAX_LEAF_FAN_OUT {
            violations.push(format!(
                "{}: leaf fan-out {} exceeds cap {} ({:?})",
                rel,
                analysis.internal_edges.len(),
                MAX_LEAF_FAN_OUT,
                analysis.internal_edges
            ));
        }

        for f in &analysis.functions {
            if f.loc > MAX_FN_LOC {
                violations.push(format!(
                    "{}:{} fn `{}` is {} LOC (exceeds cap {})",
                    rel, f.start_line, f.name, f.loc, MAX_FN_LOC
                ));
            }
        }
    }

    // Crate root `src/lib.rs` (facade/shims) & binary entrypoint `src/main.rs`
    let lib_src = fs::read_to_string(repo_src_dir().join("lib.rs")).expect("read src/lib.rs");
    let lib_analysis = analyze_rust_source(&lib_src, &[], true, false, &known_ids);
    if !lib_analysis.parse_errors.is_empty() {
        violations.push(format!(
            "lib.rs: parse errors {:?}",
            lib_analysis.parse_errors
        ));
    }
    if !lib_analysis.forbidden_constructs.is_empty() {
        violations.push(format!(
            "lib.rs: forbidden constructs {:?}",
            lib_analysis.forbidden_constructs
        ));
    }
    if lib_analysis.prod_loc > MAX_LIB_RS_PROD_LOC {
        violations.push(format!(
            "lib.rs: prod LOC {} exceeds cap {}",
            lib_analysis.prod_loc, MAX_LIB_RS_PROD_LOC
        ));
    }

    let main_src = fs::read_to_string(repo_src_dir().join("main.rs")).expect("read src/main.rs");
    let main_analysis = analyze_rust_source(&main_src, &[], false, false, &known_ids);
    if !main_analysis.parse_errors.is_empty() {
        violations.push(format!(
            "main.rs: parse errors {:?}",
            main_analysis.parse_errors
        ));
    }
    if !main_analysis.forbidden_constructs.is_empty() {
        violations.push(format!(
            "main.rs: forbidden constructs {:?}",
            main_analysis.forbidden_constructs
        ));
    }
    if main_analysis.prod_loc > MAX_MAIN_RS_PROD_LOC {
        violations.push(format!(
            "main.rs: prod LOC {} exceeds cap {}",
            main_analysis.prod_loc, MAX_MAIN_RS_PROD_LOC
        ));
    }

    assert!(
        violations.is_empty(),
        "Size/cohesion violations across enforced layers:\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave1_config_models_cycle_permanently_broken() {
    let (_, known_ids) = collect_all_enforced_files();
    let types_path = repo_src_dir().join("foundation").join("types.rs");
    let src = fs::read_to_string(&types_path).expect("read foundation/types.rs");
    let mod_path = vec!["foundation".to_string(), "types".to_string()];
    let analysis = analyze_rust_source(&src, &mod_path, false, true, &known_ids);

    assert!(
        !analysis.internal_edges.contains("foundation::config")
            && !analysis.internal_edges.contains("config")
            && !analysis.internal_edges.contains("foundation::audit")
            && !analysis.internal_edges.contains("audit"),
        "config <-> models cycle regression detected in foundation/types.rs: {:?}",
        analysis.internal_edges
    );
}

#[test]
fn test_arch_guard_parser_self_tests() {
    let (_, known_ids) = collect_all_enforced_files();

    // 1. Inline crate::, nested use groups, root shim canonicalization, macro token_trees,
    //    serde attribute callback, inline `mod inner { use super::...; }`, nested cfg(all(any(...)))
    let sample_leaf = r##"
use super::{diag, text::{sha256_hex, self as txt}};

#[derive(serde::Deserialize)]
pub struct Holder {
    #[serde(default = "crate::pr_gate::default_x")]
    pub x: usize,
}

pub fn helper<'a>(s: &'a str, b: u8) -> &'a str {
    let _raw = br#"crate::evil::not_an_import { { {"#;
    let _brace = matches!(b, b'{' | b';');
    let _ = crate::config::estimate_tokens(s);
    let _v = vec![crate::rlvr_cert::RLVR_SCHEMA_VERSION];
    s
}

#[cfg(test)]
mod inline_tests {
    use crate::mutation_gate::process::strip_never_forward_env_vars;
    #[test]
    fn dummy() { let _ = strip_never_forward_env_vars; }
}

// Production-compiled `cfg(all(any(unix, test, windows)))` MUST NOT be skipped as #[cfg(test)]!
#[cfg(all(any(unix, test, windows)))]
pub fn prod_under_complex_cfg() {
    let _ = crate::ast_graph::MAX_SOURCE_FILE_BYTES;
}

// Inline submodule `super::` resolves to enclosing file module (`foundation::sample`), NOT sibling!
mod inner {
    use super::helper;
    pub fn call_parent() { let _ = helper; }
}
"##;
    let mut test_known = known_ids.clone();
    test_known.insert("foundation::sample".to_string());
    let a = analyze_rust_source(
        sample_leaf,
        &["foundation".to_string(), "sample".to_string()],
        false,
        true,
        &test_known,
    );
    assert!(a.parse_errors.is_empty(), "{:?}", a.parse_errors);
    assert!(a.internal_edges.contains("foundation::diag"));
    assert!(a.internal_edges.contains("foundation::text"));
    assert!(
        a.internal_edges.contains("foundation::config"),
        "Root shim `crate::config` must canonicalize to `foundation::config`: {:?}",
        a.internal_edges
    );
    assert!(
        !a.shim_violations.is_empty(),
        "Root shim usage inside enforced layer must be flagged"
    );
    assert!(
        a.internal_edges.contains("engines::rlvr_cert"),
        "Must detect crate:: inside macro token_tree: {:?}",
        a.internal_edges
    );
    assert!(
        a.internal_edges.contains("engines::pr_gate"),
        "Must detect crate:: inside #[serde(default = \"...\")]: {:?}",
        a.internal_edges
    );
    assert!(
        a.internal_edges.contains("analyzers::ast_index"),
        "Must NOT skip cfg(all(any(unix, test, windows))): {:?}",
        a.internal_edges
    );
    assert!(
        !a.internal_edges.contains("mutation_gate")
            && !a.internal_edges.contains("analyzers::mutation"),
        "Must ignore imports inside #[cfg(test)]: {:?}",
        a.internal_edges
    );
    assert!(
        !a.internal_edges.contains("foundation::helper"),
        "Inline mod inner `use super::helper` must resolve to enclosing file, not sibling: {:?}",
        a.internal_edges
    );
    assert_eq!(a.functions.len(), 3, "Expected 3 prod functions: {:?}", a.functions);

    // 2. Relative child re-export inside mod.rs + reverse leaf -> mod.rs cycle detection
    let sample_mod = "mod policy;\npub use policy::HookOutcome;\n";
    let mod_a = analyze_rust_source(
        sample_mod,
        &["engines".to_string(), "hooks".to_string()],
        true,
        true,
        &known_ids,
    );
    assert!(
        mod_a.internal_edges.contains("engines::hooks::policy"),
        "mod.rs relative child import must resolve: {:?}",
        mod_a.internal_edges
    );

    let bad_leaf = "use super::HookOutcome;\npub fn f() { let _ = HookOutcome; }\n";
    let leaf_a = analyze_rust_source(
        bad_leaf,
        &[
            "engines".to_string(),
            "hooks".to_string(),
            "shell_role".to_string(),
        ],
        false,
        true,
        &known_ids,
    );
    assert!(
        leaf_a.internal_edges.contains("engines::hooks"),
        "Leaf importing item from enclosing mod.rs must resolve to `engines::hooks`: {:?}",
        leaf_a.internal_edges
    );

    // 3. Adversarial bypass vectors: `#[cfg_attr(..., path = "...")]`, `extern crate`, `use crate as root`, `include!`, `super::` in mod.rs
    let sample_bypass = r#"
extern crate self as root;
use crate as croot;
#[cfg_attr(all(), path = "../evil.rs")]
pub mod sneaky;
pub fn bad() {
    let _ = super::ast_graph::MAX_SOURCE_FILE_BYTES;
    include!("../secret.rs");
}
"#;
    let m = analyze_rust_source(
        sample_bypass,
        &["foundation".to_string()],
        true,
        true,
        &known_ids,
    );
    assert!(
        m.internal_edges.contains("analyzers::ast_index"),
        "{:?}",
        m.internal_edges
    );
    assert!(
        m.internal_edges.contains("<crate_root_alias_or_glob>"),
        "Must catch `use crate as croot`: {:?}",
        m.internal_edges
    );
    assert!(
        m.forbidden_constructs.len() >= 3,
        "Must catch extern crate, cfg_attr(path=), and include!: {:?}",
        m.forbidden_constructs
    );
}

fn unquote_rust_string_literal(kind: &str, raw_txt: &str) -> String {
    let trimmed = raw_txt.trim();
    match kind {
        "string_literal" => trimmed.trim_matches('"').to_string(),
        "byte_string_literal" => trimmed
            .strip_prefix("b\"")
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(trimmed)
            .to_string(),
        "raw_string_literal" => {
            let body = trimmed.strip_prefix('b').unwrap_or(trimmed);
            let body = body.strip_prefix('r').unwrap_or(body);
            let hashes = body.bytes().take_while(|&b| b == b'#').count();
            let rest = &body[hashes..];
            let inner = rest.strip_prefix('"').unwrap_or(rest);
            let suffix = format!("\"{}", "#".repeat(hashes));
            inner.strip_suffix(&suffix).unwrap_or(inner).to_string()
        }
        _ => trimmed.to_string(),
    }
}

fn collect_prod_string_literals(
    node: Node<'_>,
    src: &str,
    out: &mut Vec<(usize, String)>,
) {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
    let mut skip_next_item = false;

    for child in children {
        let k = child.kind();
        if k == "attribute_item" {
            if is_cfg_test_attr(node_text(child, src)) {
                skip_next_item = true;
            }
            continue;
        }
        if matches!(k, "line_comment" | "block_comment") {
            continue;
        }
        if skip_next_item {
            skip_next_item = false;
            continue;
        }
        if matches!(k, "string_literal" | "raw_string_literal" | "byte_string_literal") {
            let txt = node_text(child, src);
            out.push((
                child.start_position().row + 1,
                unquote_rust_string_literal(k, txt),
            ));
            continue;
        }
        collect_prod_string_literals(child, src, out);
    }
}

fn walk_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk_rs_files_recursive(&p, out);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
}

#[test]
fn test_wave4_core4_mutation_runners_no_tier2_builtins() {
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut_dir = repo_src_dir().join("analyzers").join("mutation");
    walk_rs_files_recursive(&mut_dir.join("runners"), &mut targets);
    targets.push(mut_dir.join("probe.rs"));
    targets.push(mut_dir.join("classify.rs"));

    let forbidden = [
        "mvn", "mvnw", "gradle", "gradlew", "javac", "dotnet", "clang", "clang++", "gcc", "g++",
        "zig", "ziglang", "msbuild", "csc",
    ];
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("set rust grammar");

    let mut violations = Vec::new();
    for path in targets {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = fs::read_to_string(&path).expect("read runner/probe/classify file");
        let tree = parser.parse(&src, None).expect("parse rust file");
        let mut lits = Vec::new();
        collect_prod_string_literals(tree.root_node(), &src, &mut lits);
        for (line, val) in lits {
            let lower = val.trim().to_ascii_lowercase();
            let stripped = lower
                .strip_suffix(".exe")
                .or_else(|| lower.strip_suffix(".cmd"))
                .or_else(|| lower.strip_suffix(".bat"))
                .unwrap_or(&lower);
            if forbidden.contains(&stripped) {
                violations.push(format!(
                    "{}:{}: forbidden Tier-2 built-in command literal `{}`",
                    rel, line, val
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Core-4 mutation runner/probe/classify purity violated (Tier-2 tools must go via Open JSON Runner Protocol v1):\n  - {}",
        violations.join("\n  - ")
    );
}

#[test]
fn test_wave5_zero_legacy_root_files_and_zero_shims() {
    let src_dir = repo_src_dir();
    let mut root_files = BTreeSet::new();
    let mut root_dirs = BTreeSet::new();

    for entry in fs::read_dir(&src_dir).expect("read src/").flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            root_dirs.insert(name);
        } else {
            root_files.insert(name);
        }
    }

    let expected_files: BTreeSet<String> = ["lib.rs", "main.rs"]
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let expected_dirs: BTreeSet<String> = ENFORCED_LAYERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    assert_eq!(
        root_files, expected_files,
        "Wave 5 forbids legacy root files in `src/`; expected only {:?}, got {:?}",
        expected_files, root_files
    );
    assert_eq!(
        root_dirs, expected_dirs,
        "Wave 5 requires exact 4 layer directories in `src/`; expected {:?}, got {:?}",
        expected_dirs, root_dirs
    );

    // AST-verify `src/lib.rs`: 0 parse errors, 0 `use_declaration`, 0 inline `mod { ... }`, exact 4 external `pub mod`.
    let lib_src = fs::read_to_string(src_dir.join("lib.rs")).expect("read src/lib.rs");
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("set rust grammar");
    let tree = parser.parse(&lib_src, None).expect("parse src/lib.rs");
    let root = tree.root_node();
    assert!(!root.has_error(), "src/lib.rs must have zero parse errors");

    let mut pub_ext_mods = BTreeSet::new();
    let mut lib_violations = Vec::new();
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "line_comment" | "block_comment" | "inner_attribute_item" => {}
            "mod_item" => {
                let txt = node_text(child, &lib_src);
                let has_body = child.child_by_field_name("body").is_some();
                if has_body {
                    lib_violations.push(format!("Inline `mod` block forbidden in src/lib.rs: {}", txt));
                } else if !txt.trim_start().starts_with("pub mod ") {
                    lib_violations.push(format!("Non-pub mod in src/lib.rs: {}", txt));
                } else if let Some(name_node) = child.child_by_field_name("name") {
                    pub_ext_mods.insert(node_text(name_node, &lib_src).to_string());
                }
            }
            other => {
                lib_violations.push(format!(
                    "Forbidden top-level item `{}` in src/lib.rs (zero shims allowed): {}",
                    other,
                    node_text(child, &lib_src)
                ));
            }
        }
    }
    assert!(
        lib_violations.is_empty(),
        "src/lib.rs zero-shim lock violated:\n  - {}",
        lib_violations.join("\n  - ")
    );
    assert_eq!(
        pub_ext_mods, expected_dirs,
        "src/lib.rs must expose exact 4 layers {:?}, got {:?}",
        expected_dirs, pub_ext_mods
    );

    // Total `src/**/*.rs` production LOC ceiling (`<= 64,000` prod LOC after Wave 3 polyglot witnesses).
    let (enforced_files, known_ids) = collect_all_enforced_files();
    let mut total_prod_loc = 0usize;
    for (path, mod_path, is_mod_rs) in &enforced_files {
        let src = fs::read_to_string(path).expect("read src file");
        total_prod_loc += analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids).prod_loc;
    }
    total_prod_loc += analyze_rust_source(&lib_src, &[], true, false, &known_ids).prod_loc;
    let main_src = fs::read_to_string(src_dir.join("main.rs")).expect("read src/main.rs");
    total_prod_loc += analyze_rust_source(&main_src, &[], false, false, &known_ids).prod_loc;

    assert!(
        total_prod_loc <= MAX_TOTAL_SRC_PROD_LOC,
        "Total `src/**/*.rs` production LOC {} exceeds Wave 5 ceiling {}",
        total_prod_loc,
        MAX_TOTAL_SRC_PROD_LOC
    );
}

#[test]
fn test_wave5_intra_layer2_dag() {
    let (files, known_ids) = collect_all_enforced_files();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut violations = Vec::new();

    let registered_engines: BTreeSet<String> =
        ["blind", "hooks", "pr_gate", "rlvr_cert", "receipt"]
            .into_iter()
            .map(ToString::to_string)
            .collect();
    let mut seen_engines: BTreeSet<String> = BTreeSet::new();

    for (path, mod_path, is_mod_rs) in &files {
        let rel = path
            .strip_prefix(repo_src_dir())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let id = mod_path.join("::");
        let src = fs::read_to_string(path).expect("read src file");
        let analysis = analyze_rust_source(&src, mod_path, *is_mod_rs, true, &known_ids);

        if mod_path.first().map(String::as_str) == Some("engines") {
            if mod_path.len() == 1 {
                for edge in &analysis.internal_edges {
                    if !edge.starts_with("engines::") {
                        violations.push(format!(
                            "{}: `engines/mod.rs` must only reference registered `engines::*` modules, found `{}`",
                            rel, edge
                        ));
                    }
                }
            } else {
                let subsys = mod_path[1].as_str();
                seen_engines.insert(subsys.to_string());
                if !registered_engines.contains(subsys) {
                    violations.push(format!(
                        "{}: unregistered Layer-2 subsystem `engines::{}` (must be registered in Intra-Layer-2 DAG)",
                        rel, subsys
                    ));
                } else {
                    for edge in &analysis.internal_edges {
                        if edge == "engines" {
                            violations.push(format!(
                                "{}: `{}` must not import `engines` root facade directly",
                                rel, id
                            ));
                            continue;
                        }
                        if id == "engines::pr_gate::types" && edge.starts_with("engines::") {
                            violations.push(format!(
                                "{}: `engines::pr_gate::types` must have 0 `engines::*` edges, found `{}`",
                                rel, edge
                            ));
                            continue;
                        }
                        if !edge.starts_with("engines::") {
                            continue;
                        }
                        let same_subsys = edge == &format!("engines::{}", subsys)
                            || edge.starts_with(&format!("engines::{}::", subsys));
                        if same_subsys {
                            continue;
                        }
                        let allowed = match subsys {
                            "blind" | "pr_gate" => false,
                            "hooks" => {
                                id == "engines::hooks::file_guard"
                                    && edge == "engines::pr_gate::runner_config"
                            }
                            "rlvr_cert" => edge == "engines::pr_gate::types",
                            "receipt" => matches!(
                                edge.as_str(),
                                "engines::pr_gate::types"
                                    | "engines::pr_gate::waivers"
                                    | "engines::rlvr_cert::types"
                            ),
                            _ => false,
                        };
                        if !allowed {
                            violations.push(format!(
                                "{}: forbidden Intra-Layer-2 cross-subsystem edge `{}` -> `{}` (leaf-only allowlist enforced)",
                                rel, id, edge
                            ));
                        }
                    }
                }
            }
        }

        graph.insert(id, analysis.internal_edges);
    }

    if seen_engines != registered_engines {
        violations.push(format!(
            "Layer-2 registered engines mismatch: expected {:?}, saw {:?}",
            registered_engines, seen_engines
        ));
    }

    // Transitive non-mutation guard: `engines::blind`, `engines::hooks*`, `engines::receipt*`,
    // and `engines::pr_gate::{types, waivers, runner_config}` must all exist in graph and have
    // 0 transitive paths to `analyzers::mutation*`.
    let mut non_mut_roots: Vec<String> = vec![
        "engines::blind".to_string(),
        "engines::pr_gate::types".to_string(),
        "engines::pr_gate::waivers".to_string(),
        "engines::pr_gate::runner_config".to_string(),
    ];
    let mut saw_receipt_root = false;
    let mut saw_hooks_root = false;
    for node_id in graph.keys() {
        if node_id == "engines::receipt" || node_id.starts_with("engines::receipt::") {
            saw_receipt_root = true;
            non_mut_roots.push(node_id.clone());
        } else if node_id == "engines::hooks" || node_id.starts_with("engines::hooks::") {
            saw_hooks_root = true;
            non_mut_roots.push(node_id.clone());
        }
    }
    if !saw_receipt_root {
        violations.push("Non-mutation guard found 0 `engines::receipt*` nodes in graph".to_string());
    }
    if !saw_hooks_root {
        violations.push("Non-mutation guard found 0 `engines::hooks*` nodes in graph".to_string());
    }

    for root_id in non_mut_roots {
        if !graph.contains_key(&root_id) {
            violations.push(format!(
                "Non-mutation guard root `{}` missing from module graph (stale rename?)",
                root_id
            ));
            continue;
        }
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = vec![root_id.clone()];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if cur == "analyzers::mutation" || cur.starts_with("analyzers::mutation::") {
                violations.push(format!(
                    "Non-mutation transitive guard violated: `{}` transitively reaches `{}`",
                    root_id, cur
                ));
                continue;
            }
            if let Some(neighbors) = graph.get(&cur) {
                for nxt in neighbors {
                    if !visited.contains(nxt) {
                        stack.push(nxt.clone());
                    }
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Wave 5 Intra-Layer-2 DAG violations:\n  - {}",
        violations.join("\n  - ")
    );
}
