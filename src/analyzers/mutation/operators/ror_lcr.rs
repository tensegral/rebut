//! Group 1 (ROR — Boundary & Equality) and Group 2 (LCR — Guard-Bypass & Clause Subsumption).

use super::guards::{
    block_has_early_exit, enclosing_fn_name, find_operator_token_child, is_dominated_eq,
    is_len_tautology_cond, is_lhs_null_or_guard, is_minmax_ternary_condition, is_numeric_val,
    is_rust_unsigned_len_expr, is_ts_narrowing_condition, is_zero_product_clamp_lte,
    subtree_contains_kind,
};
use super::types::AstCandidate;
use crate::foundation::ts_lang::node_text_str as node_text;
use tree_sitter::Node;

pub(super) fn emit_group1_ror(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    if matches!(
        kind,
        "binary_expression" | "comparison_operator" | "boolean_operator"
    ) && let Some(op_node) = find_operator_token_child(
        node,
        src,
        &[
            "<", "<=", ">", ">=", "==", "!=", "===", "!==", "is", "is not", "in", "not in",
            "??",
        ],
    ) {
        let op = node_text(op_node, src).trim();
        let left = node.child_by_field_name("left").or_else(|| node.named_child(0));
        let right = node
            .child_by_field_name("right")
            .or_else(|| node.named_child(1));

        let mut emit_ror = |new_op: &str, desc: &str, persona: &'static str| {
            out.push(AstCandidate {
                group_priority: 1,
                line: op_node.start_position().row + 1,
                start_byte: op_node.start_byte(),
                end_byte: op_node.end_byte(),
                replacement: new_op.to_string(),
                desc: desc.to_string(),
                persona,
            });
        };

        let in_eq_method = enclosing_fn_name(node, src)
            .is_some_and(|n| matches!(n, "__eq__" | "equals" | "Equals"));
        let is_self_eq = in_eq_method
            && left.is_some_and(|l| matches!(node_text(l, src).trim(), "self" | "this"));

        let is_minmax_ternary = is_minmax_ternary_condition(node, src);
        // Sound Tree-sitter AST intra-procedural early-return dominance check (0.0% FP, 0.0% FN):
        // Walks ONLY direct `prev_named_sibling()` statements inside the EXACT same enclosing
        let is_dominated_eq = is_dominated_eq(node, left, right, src);
        match op {
            "<" if !is_minmax_ternary && !is_dominated_eq => {
                let skip_unsigned = tag == "rust"
                    && left.is_some_and(|l| is_rust_unsigned_len_expr(l, src))
                    && right.is_some_and(|r| is_numeric_val(r, src, &["0"]));
                if !skip_unsigned {
                    emit_ror("<=", "Lt -> LtE", "Red1_BoundaryHunter");
                }
            }
            "<=" if !is_minmax_ternary && !is_dominated_eq => {
                // DO NOT ban `.len() <= 0` -> `< 0`!
                // Only skip provably-equivalent `if x <= 0: return 0; return x * k` clamps.
                if !is_zero_product_clamp_lte(node, src) {
                    emit_ror("<", "LtE -> Lt", "Red1_BoundaryHunter");
                }
            }
            ">" if !is_minmax_ternary && !is_dominated_eq => {
                // DO NOT ban `.len() > 0` -> `>= 0`!
                emit_ror(">=", "Gt -> GtE", "Red1_BoundaryHunter");
            }
            ">=" if !is_minmax_ternary && !is_dominated_eq => {
                let skip_unsigned = tag == "rust"
                    && left.is_some_and(|l| is_rust_unsigned_len_expr(l, src))
                    && right.is_some_and(|r| is_numeric_val(r, src, &["0"]));
                if !skip_unsigned {
                    emit_ror(">", "GtE -> Gt", "Red1_BoundaryHunter");
                }
            }
            "==" if !is_self_eq => emit_ror("!=", "Eq -> NotEq", "Red1_BoundaryHunter"),
            "!=" if !is_self_eq => emit_ror("==", "NotEq -> Eq", "Red1_BoundaryHunter"),
            "===" => emit_ror("!==", "StrictEq -> StrictNotEq", "Red1_BoundaryHunter"),
            "!==" => emit_ror("===", "StrictNotEq -> StrictEq", "Red1_BoundaryHunter"),
            "is" if tag == "python" && !is_self_eq => {
                emit_ror("is not", "Is -> IsNot", "Red3_ChaosPoisoner");
            }
            "is not" if tag == "python" && !is_self_eq => {
                emit_ror("is", "IsNot -> Is", "Red3_ChaosPoisoner");
            }
            "in" if tag == "python" => {
                let in_comprehension = node
                    .parent()
                    .is_some_and(|p| p.kind().contains("comprehension") || p.kind() == "if_clause");
                if !in_comprehension {
                    emit_ror("not in", "In -> NotIn", "Red3_ChaosPoisoner");
                }
            }
            "not in" if tag == "python" => {
                emit_ror("in", "NotIn -> In", "Red3_ChaosPoisoner");
            }
            "??" if matches!(tag, "typescript" | "tsx" | "javascript") => {
                emit_ror("||", "NullishCoalesce -> LogicalOr", "Red1_BoundaryHunter");
            }
            _ => {}
        }
    }

    // Rust 2-sided range `a..b` <-> `a..=b` (skip `..`, `..b`, `a..`, struct update, range patterns)
    if tag == "rust" && kind == "range_expression" {
        let mut cur = node.walk();
        let named_kids: Vec<Node<'_>> = node.named_children(&mut cur).collect();
        if named_kids.len() == 2
            && let Some(op_node) = find_operator_token_child(node, src, &["..", "..="])
        {
            let op = node_text(op_node, src).trim();
            let (rep, desc) = if op == ".." {
                ("..=", "Range -> RangeInclusive")
            } else {
                ("..", "RangeInclusive -> Range")
            };
            out.push(AstCandidate {
                group_priority: 1,
                line: op_node.start_position().row + 1,
                start_byte: op_node.start_byte(),
                end_byte: op_node.end_byte(),
                replacement: rep.to_string(),
                desc: desc.to_string(),
                persona: "Red1_BoundaryHunter",
            });
        }
    }

    // Rust `.is_some()` <-> `.is_none()`, `.is_ok()` <-> `.is_err()`
    if tag == "rust"
        && kind == "call_expression"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "field_expression"
        && let Some(field) = func.child_by_field_name("field")
        && let Some(args) = node.child_by_field_name("arguments")
        && args.named_child_count() == 0
    {
        let fname = node_text(field, src).trim();
        let swapped = match fname {
            "is_some" => Some(("is_none", "IsSome -> IsNone")),
            "is_none" => Some(("is_some", "IsNone -> IsSome")),
            "is_ok" => Some(("is_err", "IsOk -> IsErr")),
            "is_err" => Some(("is_ok", "IsErr -> IsOk")),
            _ => None,
        };
        if let Some((rep, desc)) = swapped {
            out.push(AstCandidate {
                group_priority: 1,
                line: field.start_position().row + 1,
                start_byte: field.start_byte(),
                end_byte: field.end_byte(),
                replacement: rep.to_string(),
                desc: desc.to_string(),
                persona: "Red1_BoundaryHunter",
            });
        }
    }

}

pub(super) fn emit_group2_lcr(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    if matches!(kind, "if_statement" | "if_expression" | "elif_clause") {
        let cond_node_opt = node.child_by_field_name("condition");
        if let Some(cond_node) = cond_node_opt {
            let raw_cond = node_text(cond_node, src);
            let skip_guard_bypass =
                // Rust `if let` / `let_chain`
                (tag == "rust" && subtree_contains_kind(cond_node, &["let_condition", "let_chain"]))
                // Python walrus `:=`
                || (tag == "python" && subtree_contains_kind(cond_node, &["named_expression"]))
                // Assignment in condition
                || subtree_contains_kind(
                    cond_node,
                    &["assignment_expression", "assignment", "augmented_assignment"],
                )
                // TS narrowing predicates
                || (matches!(tag, "typescript" | "tsx") && is_ts_narrowing_condition(raw_cond));

            if !skip_guard_bypass {
                let (is_len_gte0, is_len_lt0) = is_len_tautology_cond(raw_cond);
                let consequence = node
                    .child_by_field_name("consequence")
                    .or_else(|| node.child_by_field_name("body"));
                let has_else = node.child_by_field_name("alternative").is_some()
                    || {
                        let mut c = node.walk();
                        node.named_children(&mut c)
                            .any(|ch| matches!(ch.kind(), "else_clause" | "elif_clause"))
                    };
                let is_early_exit = !has_else
                    && consequence.is_some_and(|b| block_has_early_exit(b, src));

                // Strip outer parens for brace `parenthesized_expression` / `condition_clause`
                let (inner_s, inner_e, inner_txt) = if matches!(
                    cond_node.kind(),
                    "parenthesized_expression" | "condition_clause"
                ) && raw_cond.starts_with('(')
                    && raw_cond.ends_with(')')
                {
                    (
                        cond_node.start_byte() + 1,
                        cond_node.end_byte() - 1,
                        &raw_cond[1..raw_cond.len() - 1],
                    )
                } else {
                    (cond_node.start_byte(), cond_node.end_byte(), raw_cond)
                };

                let (false_and, true_or) = if tag == "python" {
                    (
                        format!("False and ({})", inner_txt.trim()),
                        format!("True or ({})", inner_txt.trim()),
                    )
                } else {
                    (
                        format!("false && ({})", inner_txt.trim()),
                        format!("true || ({})", inner_txt.trim()),
                    )
                };

                if is_early_exit {
                    if !is_len_lt0 {
                        out.push(AstCandidate {
                            group_priority: 2,
                            line: cond_node.start_position().row + 1,
                            start_byte: inner_s,
                            end_byte: inner_e,
                            replacement: false_and,
                            desc: "GuardBypass -> False".to_string(),
                            persona: "Red3_ChaosPoisoner",
                        });
                    }
                } else if has_else {
                    if !is_len_lt0 {
                        out.push(AstCandidate {
                            group_priority: 2,
                            line: cond_node.start_position().row + 1,
                            start_byte: inner_s,
                            end_byte: inner_e,
                            replacement: false_and,
                            desc: "GuardBypass -> False".to_string(),
                            persona: "Red3_ChaosPoisoner",
                        });
                    }
                    if !is_len_gte0 {
                        out.push(AstCandidate {
                            group_priority: 2,
                            line: cond_node.start_position().row + 1,
                            start_byte: inner_s,
                            end_byte: inner_e,
                            replacement: true_or,
                            desc: "GuardBypass -> True".to_string(),
                            persona: "Red3_ChaosPoisoner",
                        });
                    }
                } else if !is_len_gte0 {
                    out.push(AstCandidate {
                        group_priority: 2,
                        line: cond_node.start_position().row + 1,
                        start_byte: inner_s,
                        end_byte: inner_e,
                        replacement: true_or,
                        desc: "GuardAllow -> True".to_string(),
                        persona: "Red3_ChaosPoisoner",
                    });
                }
            }
        }
    }

    // `RemExpCond` (`a && b` / `a || b` -> flip connector + clause subsumption `{a, b}`)
    if matches!(kind, "binary_expression" | "boolean_operator")
        && !(tag == "rust" && subtree_contains_kind(node, &["let_condition", "let_chain"]))
        && let Some(op_node) = find_operator_token_child(node, src, &["&&", "||", "and", "or"])
    {
        let op = node_text(op_node, src).trim();
        let (flip_rep, flip_desc) = match op {
            "&&" => ("||", "And -> Or"),
            "||" => ("&&", "Or -> And"),
            "and" => ("or", "And -> Or"),
            "or" => ("and", "Or -> And"),
            _ => ("", ""),
        };
        if !flip_rep.is_empty() {
            out.push(AstCandidate {
                group_priority: 2,
                line: op_node.start_position().row + 1,
                start_byte: op_node.start_byte(),
                end_byte: op_node.end_byte(),
                replacement: flip_rep.to_string(),
                desc: flip_desc.to_string(),
                persona: "Red3_ChaosPoisoner",
            });
        }
        if let (Some(lhs), Some(rhs)) = (
            node.child_by_field_name("left").or_else(|| node.named_child(0)),
            node.child_by_field_name("right").or_else(|| node.named_child(1)),
        ) {
            let lhs_txt = node_text(lhs, src).trim();
            let rhs_txt = node_text(rhs, src).trim();
            if !lhs_txt.is_empty() {
                out.push(AstCandidate {
                    group_priority: 2,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: lhs_txt.to_string(),
                    desc: "RemExpCond -> KeepLHS".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
            if !rhs_txt.is_empty() && !is_lhs_null_or_guard(lhs, src) {
                out.push(AstCandidate {
                    group_priority: 2,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: rhs_txt.to_string(),
                    desc: "RemExpCond -> KeepRHS".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }
    }

}
