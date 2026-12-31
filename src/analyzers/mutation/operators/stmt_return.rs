//! Group 3 (SBR/SDL — Void Side-Effect & Branch Deletion) and
//! Group 4 (Type-Safe Return, Same-Type Chaining Omission & Boundary Slice).

use super::guards::{
    build_go_scope_stats, enclosing_fn_node, find_operator_token_child, go_deletion_is_safe,
    is_inside_go_if_err_not_nil, is_rust_typed_or_return_position, is_statement_position_if,
    python_enclosing_fn_allows_none_return, subtree_contains_kind,
};
use super::types::{AstCandidate, GoScopeStats};
use crate::foundation::ts_lang::node_text_str as node_text;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_group3_sbr(
    node: Node<'_>,
    root: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    start_line: usize,
    end_line: usize,
    arid: &HashSet<usize>,
    go_stats_cache: &mut HashMap<usize, GoScopeStats>,
    out: &mut Vec<AstCandidate>,
) {
    // 3a. Void call / field assignment statement deletion
    let is_go_direct_sdl = tag == "go"
        && node.parent().is_some_and(|p| p.kind() == "statement_list")
        && (kind == "call_expression"
            || (kind == "assignment_statement"
                && find_operator_token_child(node, src, &["="]).is_some()
                && node.child_by_field_name("left").is_some_and(|l| {
                    subtree_contains_kind(l, &["selector_expression", "index_expression"])
                })));
    if kind == "expression_statement" || is_go_direct_sdl {
        let stmt_txt = node_text(node, src).trim();
        let rust_has_semi = tag != "rust" || stmt_txt.ends_with(';');
        let inner = if is_go_direct_sdl {
            Some(node)
        } else {
            node.named_child(0)
        };
        let is_deletable_side_effect = is_go_direct_sdl
            || inner.is_some_and(|ch| {
                let ck = ch.kind();
                let is_void_call = matches!(
                    ck,
                    "call" | "call_expression" | "method_invocation" | "invocation_expression"
                );
                let is_field_assign = matches!(ck, "assignment" | "assignment_expression")
                    && ch.child_by_field_name("left").is_some_and(|l| {
                        matches!(
                            l.kind(),
                            "attribute"
                                | "member_expression"
                                | "field_expression"
                                | "field_access"
                                | "member_access_expression"
                                | "selector_expression"
                                | "subscript"
                                | "subscript_expression"
                                | "index_expression"
                        )
                    });
                is_void_call || is_field_assign
            });
        // Skip standalone Python `a >> b` DSL statements
        let is_py_dsl_shift = tag == "python"
            && inner.is_some_and(|ch| ch.kind() == "binary_operator");

        if rust_has_semi && is_deletable_side_effect && !is_py_dsl_shift {
            let go_ok = if tag == "go" {
                let fn_n = enclosing_fn_node(node);
                let key = fn_n.map(|f| f.id()).unwrap_or(0);
                let stats = go_stats_cache
                    .entry(key)
                    .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
                go_deletion_is_safe(node, src, stats)
            } else {
                true
            };
            if go_ok {
                let rep = if tag == "python" { "pass" } else { "" };
                out.push(AstCandidate {
                    group_priority: 3,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: rep.to_string(),
                    desc: "SDL -> DeleteSideEffect".to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            }
        }
    }

    // 3b. Python-only `raise` -> `pass` (in except/else/multi-stmt if; no dup with single-stmt GuardBypass)
    if tag == "python" && kind == "raise_statement" {
        let parent_block = node.parent();
        let grand = parent_block.and_then(|b| b.parent());
        let is_single_stmt_if = parent_block.is_some_and(|b| b.named_child_count() == 1)
            && grand.is_some_and(|g| matches!(g.kind(), "if_statement" | "elif_clause"));
        let in_allowed_parent = grand.is_some_and(|g| {
            matches!(
                g.kind(),
                "except_clause" | "else_clause" | "if_statement" | "elif_clause"
            )
        });
        if in_allowed_parent && !is_single_stmt_if {
            out.push(AstCandidate {
                group_priority: 3,
                line: node.start_position().row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                replacement: "pass".to_string(),
                desc: "Raise -> Pass".to_string(),
                persona: "Red3_ChaosPoisoner",
            });
        }
    }

    // 3c. `else` branch deletion (Python/JS or statement-position if/else without mandatory return)
    if kind == "else_clause" {
        let parent_if = node.parent();
        let stmt_pos = parent_if.is_some_and(|p| is_statement_position_if(p, src, tag));
        let else_has_return = subtree_contains_kind(
            node,
            &["return_statement", "return_expression", "throw_statement", "raise_statement"],
        );
        let lang_ok = matches!(tag, "python" | "javascript" | "typescript" | "tsx")
            || (stmt_pos && !else_has_return);
        let go_ok = if tag == "go" {
            let fn_n = enclosing_fn_node(node);
            let key = fn_n.map(|f| f.id()).unwrap_or(0);
            let stats = go_stats_cache
                .entry(key)
                .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
            go_deletion_is_safe(node, src, stats)
        } else {
            true
        };
        if lang_ok && stmt_pos && go_ok && !else_has_return {
            out.push(AstCandidate {
                group_priority: 3,
                line: node.start_position().row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                replacement: String::new(),
                desc: "SBR -> DeleteElse".to_string(),
                persona: "Red3_ChaosPoisoner",
            });
        }
    }

    // 3d. Rust `match` arm deletion ONLY when an unguarded trailing `_ =>` arm exists
    if tag == "rust" && kind == "match_block" {
        let mut cur = node.walk();
        let arms: Vec<Node<'_>> = node
            .named_children(&mut cur)
            .filter(|c| c.kind() == "match_arm")
            .collect();
        let has_unguarded_wildcard = arms.last().is_some_and(|last_arm| {
            if let Some(pat) = last_arm.child_by_field_name("pattern") {
                let pt = node_text(pat, src).trim();
                pt == "_"
                    && pat.child_by_field_name("condition").is_none()
                    && !node_text(*last_arm, src).contains(" if ")
            } else {
                false
            }
        });
        if has_unguarded_wildcard && arms.len() >= 2 {
            for arm in &arms[..arms.len() - 1] {
                let arm_line = arm.start_position().row + 1;
                if arm_line >= start_line && arm_line <= end_line && !arid.contains(&arm.id()) {
                    // Consume trailing comma after arm if present
                    let mut end_b = arm.end_byte();
                    if let Some(tail) = src.get(end_b..) {
                        let ws = tail.len() - tail.trim_start().len();
                        if tail[ws..].starts_with(',') {
                            end_b += ws + 1;
                        }
                    }
                    out.push(AstCandidate {
                        group_priority: 3,
                        line: arm_line,
                        start_byte: arm.start_byte(),
                        end_byte: end_b,
                        replacement: String::new(),
                        desc: "SBR -> DeleteMatchArm".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
            }
        }
    }

}

fn emit_group4_returns(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    // 4a. Return value mutations
    if matches!(kind, "return_statement" | "return_expression") {
        let ret_val = node.named_child(0);
        if let Some(val) = ret_val {
            let vt = node_text(val, src).trim();
            match tag {
                "python" => {
                    if vt == "0" {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "1".to_string(),
                            desc: "ReturnZero -> ReturnOne".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    } else if vt == "-1" {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "1".to_string(),
                            desc: "ReturnNegOne -> ReturnOne".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    } else if vt != "None"
                        && vt != "True"
                        && vt != "False"
                        && !vt.is_empty()
                        && python_enclosing_fn_allows_none_return(node, src)
                        && !matches!(
                            val.kind(),
                            "integer"
                                | "float"
                                | "string"
                                | "none"
                                | "true"
                                | "false"
                                | "identifier"
                        )
                    {
                        out.push(AstCandidate {
                            group_priority: 4,
                            line: val.start_position().row + 1,
                            start_byte: val.start_byte(),
                            end_byte: val.end_byte(),
                            replacement: "None".to_string(),
                            desc: "ReturnExpr -> None".to_string(),
                            persona: "Red2_SideEffectNullifier",
                        });
                    }
                }
                "go" => {
                    // Go `return ..., err` -> `return ..., nil` ONLY inside `if err != nil`
                    if is_inside_go_if_err_not_nil(node, src) {
                        let mut cur = node.walk();
                        let exprs: Vec<Node<'_>> = if val.kind() == "expression_list" {
                            let mut c2 = val.walk();
                            val.named_children(&mut c2).collect()
                        } else {
                            node.named_children(&mut cur).collect()
                        };
                        if let Some(last_e) = exprs.last()
                            && last_e.kind() == "identifier"
                            && node_text(*last_e, src).trim() == "err"
                        {
                            out.push(AstCandidate {
                                group_priority: 4,
                                line: last_e.start_position().row + 1,
                                start_byte: last_e.start_byte(),
                                end_byte: last_e.end_byte(),
                                replacement: "nil".to_string(),
                                desc: "ReturnErr -> Nil".to_string(),
                                persona: "Red3_ChaosPoisoner",
                            });
                        }
                    }
                }
                "typescript" | "tsx" | "javascript"
                    if val.kind() == "array" && val.named_child_count() > 0 =>
                {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: val.start_position().row + 1,
                        start_byte: val.start_byte(),
                        end_byte: val.end_byte(),
                        replacement: "[]".to_string(),
                        desc: "ReturnArray -> EmptyArray".to_string(),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
                _ => {}
            }
            if tag != "python" {
                if vt == "0" {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: val.start_position().row + 1,
                        start_byte: val.start_byte(),
                        end_byte: val.end_byte(),
                        replacement: "1".to_string(),
                        desc: "ReturnZero -> ReturnOne".to_string(),
                        persona: "Red2_SideEffectNullifier",
                    });
                } else if vt == "-1" {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: val.start_position().row + 1,
                        start_byte: val.start_byte(),
                        end_byte: val.end_byte(),
                        replacement: "1".to_string(),
                        desc: "ReturnNegOne -> ReturnOne".to_string(),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            }
        }
    }
}

fn emit_group4_rust_typed_and_py_conv(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    // Rust type-safe return/typed-let mutations: `Some(x)` -> `None`, `vec![...]` -> `vec![]`, `&[...]` -> `&[]`
    if tag == "rust" && is_rust_typed_or_return_position(node) {
        if kind == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
            && node_text(func, src).trim() == "Some"
        {
            out.push(AstCandidate {
                group_priority: 4,
                line: node.start_position().row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                replacement: "None".to_string(),
                desc: "Some -> None".to_string(),
                persona: "Red2_SideEffectNullifier",
            });
        }
        if kind == "macro_invocation"
            && let Some(mac) = node.child_by_field_name("macro")
            && node_text(mac, src).trim() == "vec"
        {
            let full = node_text(node, src).trim();
            if full != "vec![]" && full != "vec!()" && full != "vec!{}" {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: "vec![]".to_string(),
                    desc: "VecLiteral -> EmptyVec".to_string(),
                    persona: "Red2_SideEffectNullifier",
                });
            }
        }
        if kind == "reference_expression"
            && let Some(val) = node.child_by_field_name("value")
            && val.kind() == "array_expression"
            && val.named_child_count() > 0
        {
            out.push(AstCandidate {
                group_priority: 4,
                line: node.start_position().row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                replacement: "&[]".to_string(),
                desc: "SliceLiteral -> EmptySlice".to_string(),
                persona: "Red2_SideEffectNullifier",
            });
        }
    }

    // 4b. Python high-signal 1-arg `RemConvFunc` (`abs` and non-condition `bool` only).
    // Deliberately excludes `list`/`tuple`/`set`/`float`/`sorted`, which are overwhelmingly
    // equivalent defensive copies/normalizations in real Python code (Suite 6 audit).
    if tag == "python"
        && kind == "call"
        && let Some(func) = node.child_by_field_name("function")
        && let Some(args) = node.child_by_field_name("arguments")
        && func.kind() == "identifier"
        && args.named_child_count() == 1
    {
        let fname = node_text(func, src).trim();
        let in_implicit_truthy_ctx = node.parent().is_some_and(|p| {
            matches!(
                p.kind(),
                "if_statement"
                    | "elif_clause"
                    | "while_statement"
                    | "assert_statement"
                    | "not_operator"
            ) && (p.kind() == "not_operator"
                || p.child_by_field_name("condition")
                    .is_some_and(|c| c.id() == node.id()))
        });
        if fname == "abs" || (fname == "bool" && !in_implicit_truthy_ctx) {
            let arg = args.named_child(0).unwrap();
            if !matches!(
                arg.kind(),
                "keyword_argument"
                    | "list_splat"
                    | "dictionary_splat"
                    | "generator_expression"
            ) {
                let arg_txt = node_text(arg, src).trim();
                if !arg_txt.is_empty() && !arg_txt.contains(" for ") {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: arg_txt.to_string(),
                        desc: format!("RemConvFunc -> Drop {}", fname),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            }
        }
    }
}

fn emit_group4_chaining_and_lib_pairs(
    node: Node<'_>,
    root: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    go_stats_cache: &mut HashMap<usize, GoScopeStats>,
    out: &mut Vec<AstCandidate>,
) {
    // 4c. Same-Type Chaining Omission & Safe Library Pairs
    if matches!(
        kind,
        "call" | "call_expression" | "method_invocation" | "invocation_expression"
    ) {
        // Go `strings.TrimSpace/ToLower/ToUpper` & `strings.HasPrefix`/`HasSuffix`, `Index`/`LastIndex`
        if tag == "go"
            && kind == "call_expression"
            && let Some(func) = node.child_by_field_name("function")
            && func.kind() == "selector_expression"
            && let Some(op) = func.child_by_field_name("operand")
            && let Some(field) = func.child_by_field_name("field")
            && node_text(op, src).trim() == "strings"
        {
            let fname = node_text(field, src).trim();
            if matches!(fname, "TrimSpace" | "ToLower" | "ToUpper")
                && let Some(args) = node.child_by_field_name("arguments")
                && args.named_child_count() == 1
            {
                let fn_n = enclosing_fn_node(node);
                let key = fn_n.map(|f| f.id()).unwrap_or(0);
                let stats = go_stats_cache
                    .entry(key)
                    .or_insert_with(|| build_go_scope_stats(root, fn_n, src));
                if stats.file_pkg_refs.get("strings").copied().unwrap_or(0) >= 2 {
                    let arg_txt = node_text(args.named_child(0).unwrap(), src).trim();
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: node.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: arg_txt.to_string(),
                        desc: format!("OmitChain -> Drop strings.{}", fname),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            } else if let Some((rep, desc)) = match fname {
                "HasPrefix" => Some(("HasSuffix", "HasPrefix -> HasSuffix")),
                "HasSuffix" => Some(("HasPrefix", "HasSuffix -> HasPrefix")),
                "Index" => Some(("LastIndex", "Index -> LastIndex")),
                "LastIndex" => Some(("Index", "LastIndex -> Index")),
                _ => None,
            } {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: field.start_position().row + 1,
                    start_byte: field.start_byte(),
                    end_byte: field.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }
        }

        // Receiver-method chaining across Rust, Python, TS/JS, Java, C#
        let recv_and_method: Option<(Node<'_>, Node<'_>)> = match kind {
            "call" if tag == "python" => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "attribute")
                .and_then(|f| {
                    Some((
                        f.child_by_field_name("object")?,
                        f.child_by_field_name("attribute")?,
                    ))
                }),
            "call_expression" if tag == "rust" => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "field_expression")
                .and_then(|f| {
                    Some((
                        f.child_by_field_name("value")?,
                        f.child_by_field_name("field")?,
                    ))
                }),
            "call_expression" if matches!(tag, "typescript" | "tsx" | "javascript") => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "member_expression")
                .and_then(|f| {
                    Some((
                        f.child_by_field_name("object")?,
                        f.child_by_field_name("property")?,
                    ))
                }),
            _ => None,
        };

        if let Some((recv, meth)) = recv_and_method {
            let mname = node_text(meth, src).trim();
            let omit_allowed = match tag {
                "rust" => {
                    // Rust `.trim()`/`.trim_start()`/`.trim_end()` ONLY when receiver of a chained method call
                    // (guarantees 0% String vs &str compile errors via Deref!).
                    matches!(mname, "trim" | "trim_start" | "trim_end")
                        && node.parent().is_some_and(|p| p.kind() == "field_expression")
                }
                "python" => matches!(
                    mname,
                    "strip" | "lstrip" | "rstrip" | "lower" | "upper" | "casefold" | "replace"
                ),
                "typescript" | "tsx" | "javascript" => matches!(
                    mname,
                    "trim"
                        | "trimStart"
                        | "trimEnd"
                        | "toLowerCase"
                        | "toUpperCase"
                        | "replace"
                        | "replaceAll"
                ),
                _ => false,
            };
            if omit_allowed {
                let recv_txt = node_text(recv, src).trim();
                if !recv_txt.is_empty() {
                    out.push(AstCandidate {
                        group_priority: 4,
                        line: meth.start_position().row + 1,
                        start_byte: node.start_byte(),
                        end_byte: node.end_byte(),
                        replacement: recv_txt.to_string(),
                        desc: format!("OmitChain -> Drop .{}()", mname),
                        persona: "Red2_SideEffectNullifier",
                    });
                }
            }

            // Safe library method pairs
            let lib_swap = match mname {
                "starts_with" => Some(("ends_with", "StartsWith -> EndsWith")),
                "ends_with" => Some(("starts_with", "EndsWith -> StartsWith")),
                "startswith" => Some(("endswith", "StartsWith -> EndsWith")),
                "endswith" => Some(("startswith", "EndsWith -> StartsWith")),
                "startsWith" => Some(("endsWith", "StartsWith -> EndsWith")),
                "endsWith" => Some(("startsWith", "EndsWith -> StartsWith")),
                "StartsWith" => Some(("EndsWith", "StartsWith -> EndsWith")),
                "EndsWith" => Some(("StartsWith", "EndsWith -> StartsWith")),
                "indexOf" => Some(("lastIndexOf", "IndexOf -> LastIndexOf")),
                "lastIndexOf" => Some(("indexOf", "LastIndexOf -> IndexOf")),
                "IndexOf" => Some(("LastIndexOf", "IndexOf -> LastIndexOf")),
                "LastIndexOf" => Some(("IndexOf", "LastIndexOf -> IndexOf")),
                "find" if matches!(tag, "rust" | "python") => Some(("rfind", "Find -> RFind")),
                "rfind" if matches!(tag, "rust" | "python") => Some(("find", "RFind -> Find")),
                _ => None,
            };
            if let Some((rep, desc)) = lib_swap {
                out.push(AstCandidate {
                    group_priority: 4,
                    line: meth.start_position().row + 1,
                    start_byte: meth.start_byte(),
                    end_byte: meth.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }
        }
    }
}

fn emit_group4_minmax_range_and_slice(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    if matches!(kind, "call" | "call_expression") {
        // Built-in `min` <-> `max` swap (Python bare min/max, JS/TS Math.min/max, Rust ::min/::max)
        let min_max_target: Option<(Node<'_>, &str)> = match kind {
            "call" if tag == "python" => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "identifier")
                .and_then(|f| {
                    let name = node_text(f, src).trim();
                    if !matches!(name, "min" | "max") {
                        return None;
                    }
                    let args = node.child_by_field_name("arguments")?;
                    let mut pos_count = 0usize;
                    let mut c = args.walk();
                    for ch in args.named_children(&mut c) {
                        if !matches!(
                            ch.kind(),
                            "keyword_argument" | "list_splat" | "dictionary_splat" | "comment"
                        ) {
                            pos_count += 1;
                        }
                    }
                    if pos_count >= 2 {
                        Some((f, if name == "min" { "max" } else { "min" }))
                    } else {
                        None
                    }
                }),
            "call_expression" if matches!(tag, "typescript" | "tsx" | "javascript") => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "member_expression")
                .and_then(|f| {
                    let obj = f.child_by_field_name("object")?;
                    let prop = f.child_by_field_name("property")?;
                    if node_text(obj, src).trim() != "Math" {
                        return None;
                    }
                    let name = node_text(prop, src).trim();
                    if !matches!(name, "min" | "max") {
                        return None;
                    }
                let args = node.child_by_field_name("arguments")?;
                let mut pos_count = 0usize;
                let mut c = args.walk();
                for ch in args.named_children(&mut c) {
                    if !matches!(ch.kind(), "comment" | "spread_element") {
                        pos_count += 1;
                    }
                }
                if pos_count >= 2 {
                    Some((prop, if name == "min" { "max" } else { "min" }))
                } else {
                    None
                }
            }),
        "call_expression" if tag == "rust" => node
            .child_by_field_name("function")
            .filter(|f| f.kind() == "scoped_identifier")
            .and_then(|f| {
                let full = node_text(f, src).trim();
                if !full.ends_with("::min") && !full.ends_with("::max") {
                    return None;
                }
                let name_node = f.child_by_field_name("name")?;
                let name = node_text(name_node, src).trim();
                if !matches!(name, "min" | "max") {
                    return None;
                }
                let args = node.child_by_field_name("arguments")?;
                let mut pos_count = 0usize;
                let mut c = args.walk();
                for ch in args.named_children(&mut c) {
                    if !matches!(ch.kind(), "line_comment" | "block_comment") {
                        pos_count += 1;
                    }
                }
                if pos_count >= 2 {
                    Some((name_node, if name == "min" { "max" } else { "min" }))
                } else {
                    None
                }
            }),
        _ => None,
    };
    if let Some((fn_node, rep)) = min_max_target {
        out.push(AstCandidate {
            group_priority: 4,
            line: fn_node.start_position().row + 1,
            start_byte: fn_node.start_byte(),
            end_byte: fn_node.end_byte(),
            replacement: rep.to_string(),
            desc: "CALL (min_max_swap)".to_string(),
            persona: "Red1_BoundaryHunter",
        });
    }

    // Python 1-arg `range(n)` -> `range((n) - 1)` off-by-one boundary check
    if tag == "python"
        && kind == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "identifier"
        && node_text(func, src).trim() == "range"
        && let Some(args) = node.child_by_field_name("arguments")
    {
        let mut named_args = Vec::new();
        let mut c = args.walk();
        for ch in args.named_children(&mut c) {
            if ch.kind() != "comment" {
                named_args.push(ch);
            }
        }
        if named_args.len() == 1 {
            let arg = named_args[0];
            if !matches!(
                arg.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            ) {
                let arg_txt = node_text(arg, src).trim();
                if !arg_txt.is_empty() && arg_txt != "0" && arg_txt != "0.0" {
                    out.push(AstCandidate {
                        group_priority: 5,
                        line: arg.start_position().row + 1,
                        start_byte: arg.start_byte(),
                        end_byte: arg.end_byte(),
                        replacement: format!("({}) - 1", arg_txt),
                        desc: "BOUNDARY (py_range_slice)".to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            }
        }
    }
    }

    // Python slice off-by-one: `[1:]` -> `[0:]` and `[:-1]` -> `[:]`
    if tag == "python" && kind == "slice" {
        let mut colon_count = 0usize;
        let mut start_expr: Option<Node<'_>> = None;
        let mut stop_expr: Option<Node<'_>> = None;
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            if !ch.is_named() {
                if node_text(ch, src) == ":" {
                    colon_count += 1;
                }
                continue;
            }
            if ch.kind() == "comment" {
                continue;
            }
            if colon_count == 0 {
                start_expr = Some(ch);
            } else if colon_count == 1 {
                stop_expr = Some(ch);
            }
        }
        if colon_count == 1 {
            if let (Some(st), None) = (start_expr, stop_expr) {
                if node_text(st, src).trim() == "1" {
                    out.push(AstCandidate {
                        group_priority: 5,
                        line: st.start_position().row + 1,
                        start_byte: st.start_byte(),
                        end_byte: st.end_byte(),
                        replacement: "0".to_string(),
                        desc: "BOUNDARY (py_range_slice)".to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            } else if let (None, Some(sp)) = (start_expr, stop_expr) {
                let compact_stop: String = node_text(sp, src)
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect();
                if compact_stop == "-1" {
                    out.push(AstCandidate {
                        group_priority: 5,
                        line: sp.start_position().row + 1,
                        start_byte: sp.start_byte(),
                        end_byte: sp.end_byte(),
                        replacement: String::new(),
                        desc: "BOUNDARY (py_range_slice)".to_string(),
                        persona: "Red1_BoundaryHunter",
                    });
                }
            }
        }
    }

}

pub(super) fn emit_group4_return_and_chain(
    node: Node<'_>,
    root: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    go_stats_cache: &mut HashMap<usize, GoScopeStats>,
    out: &mut Vec<AstCandidate>,
) {
    emit_group4_returns(node, kind, src, tag, out);
    emit_group4_rust_typed_and_py_conv(node, kind, src, tag, out);
    emit_group4_chaining_and_lib_pairs(node, root, kind, src, tag, go_stats_cache, out);
    emit_group4_minmax_range_and_slice(node, kind, src, tag, out);
}
